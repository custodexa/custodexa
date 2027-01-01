# Custodexa - 資料庫規格文件

> **最後更新**：2026-12-31（`20261231_executor_host_item_debug_info`：`executor_host_job_items` 加 `debug_info`（見第 87 節），不回填；不提供 Down。安全政策新增鍵 `executor_failure_probe_enabled`（無 schema 變更）。migration 共七十五條（baseline 加七十四條增量），表數不變）
> 前次更新：2026-12-26（`20261226_executor_bulk_operations` 新增批次掛載與可空的 `run_login_check`，接續 `20261225_executor_token_access`：以 API token 使用專用帳號能力所需的欄位。`host_account_scans` 加 `api_token_id`、`api_token_name`，`status` 值域加 `cancelled`（約束重建，見第 76 節）；`assets` 加 `address_token_id`、`address_token_name`、`address_token_at`（見第 3 節）；`executor_host_jobs` 加五欄、`executor_host_job_items` 加十欄與一條 CHECK（見第 86、87 節）。新欄位皆可為空、不回填；不提供 Down。migration 共七十四條（baseline 加七十三條增量），表數不變）
> 前次更新：2026-12-24（告警分級調整的交易與投遞規則；專用帳號主機動作四條增量：`20261224_executor_host_source_mode` 把工作的 `restrict_source` 換成 `source_mode` 與 `source_unknown_mode`，項目加 `source_restriction`，佈署紀錄加 `source_uncertain`；`20261224_executor_host_item_account_origin` 在項目加 `source_account_origin`；`20261224_executor_host_item_provision_origin` 與 `20261224_executor_host_item_provision_ref` 在項目加 `provision_origin`、`provision_ref`，記移除時確認過的對象（見第 85 到 87 節）。皆不提供 Down。migration 共七十二條（baseline 加七十一條增量），表數不變）
> 前次更新：2026-12-22（`20261222_executor_host_jobs`：專用帳號主機動作三張新表 `executor_host_provisions`（佈署紀錄，見第 85 節）、`executor_host_jobs`（工作，見第 86 節）、`executor_host_job_items`（逐台項目，見第 87 節）；`credential_job_authorizations.source_kind` 值域加入 `executor_host`（約束重建）。純新增加約束重建，無資料步驟；不提供 Down。安全政策新增鍵 `executor_source_addresses`（無 schema 變更）。migration 共六十八條（baseline 加六十七條增量）、應用資料表 99 張、全庫 102 張表）
> 前次更新：2026-12-21（系統安全告警明細加 `skipped_channels`，migration 共六十七條，表數不變）
> 前次更新：2026-12-01（`20261201_passkey_admin_alert_mark`：`users` 加 `passkey_admin_alerted_at`（可空），「只有 passkey 的管理者」系統告警的去重標記：發出告警時寫入、週期性檢查看到帳號已離開該狀態時清空。純加法，無資料步驟；Down 刪欄（有損，只供 parity 守衛與開發環境）。migration 共六十六條（baseline 加六十五條增量）、應用資料表 96 張、全庫 99 張表）
> 前次更新：2026-12-01（`20261201_webauthn`：新表 `webauthn_credentials`（帳號登錄的 passkey，一個帳號多列，見第 83 節）與 `webauthn_challenges`（passkey 儀式的短效挑戰值，見第 84 節），兩表外鍵指向 `users` 且隨帳號刪除；挑戰值用途一條 CHECK。純新增，不動 `users`，無資料步驟；不提供 Down，發行清單不宣告可直接降回前一版。migration 共六十五條（baseline 加六十四條增量）、應用資料表 96 張、全庫 99 張表）
> 前次更新：2026-11-21（`20261121_targeted_notification`：`notification_channels` 加 `direct_message_enabled`（對個人派送，至多一列為真、只限 `slack_app`）與 `dm_issue_notified_at`；`system_alert_outbox` 加 `audience`（`channel`／`user`）與 `recipient_user_id`（不設外鍵）兩條約束、`end_reason` 值域加 `request_resolved`、`recipient_ineligible`、`direct_message_disabled`、`no_email`、`email_ambiguous`、`recipient_not_found`，新增同一內容對同一人至多一筆的部分唯一索引，到期索引含 `audience`（見第 11、69 節）。無資料步驟、不提供 Down。migration 共六十四條（baseline 加六十三條增量），表數不變）
> 前次更新：2026-11-21（通知投遞層三條增量：`20261120_notification_delivery_layer` 新表 `notification_messages`（指令告警與系統事件的通知內容，見第 82 節）；`system_alert_outbox` 成為所有通知類別共用的待投遞紀錄，加 `category`、`message_id`、`severity`（以告警列回填）、`dest_target`、`end_reason`、`throttled_since`、`dest_version`，`alert_id` 改為可空，新增帶快照與不帶快照兩條約束，`state` 值域加 `canceled`，`dest_type` 加 `slack_app` 與空字串、`dest_language` 加空字串，到期索引改為依目的地排序（見第 69 節）；`notification_channels` 型別加 `slack_app`，加 `target`、`destination_changed_at`、`destination_version`、`abandon_notified_at`（見第 11 節）。不提供 Down。`20261121_notification_delivery_last_failed`、`20261121_notification_delivery_ended_at` 各為 `system_alert_outbox` 加一個可空欄，無資料步驟，Down 刪欄（有損，只供 parity 守衛與開發環境）。migration 共六十三條（baseline 加六十二條增量）、應用資料表 94 張、全庫 97 張表）
> 前次更新：2026-11-18（`credential_secret_versions.public_key` 的語義改寫：由「系統推送的新公鑰行」擴為「這一版私鑰對應的公鑰」，寫入私鑰的每條路徑都填入、只改密碼時隨私鑰沿用，對外的公鑰指紋由此欄計算，見第 49 節。無 migration、無 schema 變更、不回填既有列）
> 前次更新：2026-11-18（`20261118_api_token_role_level`：`api_token_roles` 加 `level character varying(16) DEFAULT 'read_write' NOT NULL`（個人 API token 每個授權角色的層級，`read` 或 `read_write`，見第 81 節）；`api_tokens` 加 `levels_recorded boolean DEFAULT false NOT NULL`（本版起建立的 token 寫為 true，供呈現「升級前建立」，見第 80 節）。純加法、無資料步驟：既有列由預設值取得 `read_write` 與 false，升級前建立的 token 行為不變。Down 刪欄（有損，只供 parity 守衛與開發環境）。同步更正正文的 migration 總數：共六十條（baseline 加五十九條增量）；表數不變）
> 前次更新：2026-11-15（`20261115_user_group_name_live_unique`：`user_groups` 的名稱唯一索引 `idx_user_groups_name` 改為只計未刪除列的部分唯一索引（`WHERE deleted_at IS NULL`），群組刪除後可用同名重建；只換索引、無資料步驟、既有列不變。Down 重建涵蓋全部列的唯一索引，已出現同名列時拒絕並維持現狀。migration 總數 +1，表數不變）
> 前次更新：2026-11-13（`20261113_api_tokens`：新表 `api_tokens`（個人 API 憑證，只存明文摘要，見第 80 節）與 `api_token_roles`（建立時授權的角色，見第 81 節）；`audit_logs` 加可為 NULL 的 `api_token_id`、`api_token_name` 兩欄與複合索引 `idx_audit_api_token_created`，兩欄納入逐列完整性驗證碼的涵蓋範圍（值為 NULL 時不進入簽章內容，既有列的驗證碼不變）。純新增、無資料步驟；不提供 Down。同步更正正文的總數：migration 共五十八條（baseline 加五十七條增量）、應用資料表 93 張、全庫 96 張表）
> 前次更新：2026-11-06（政策鍵表補 `retention_keystroke_days` 一列，無 schema 變更）
> 前次更新：2026-11-05（`20261105_keystroke_records`：新表 `keystroke_records`（鍵盤紀錄中繼資料，一個會話一列，見第 79 節），只建表與三條索引、不回填、不改既有表、不設外鍵；不提供 Down；檔案金鑰欄 `file_key_enc` 登記於信封加密的欄位登記表。新增保留天數政策鍵 `retention_keystroke_days`（出廠 0，不受檢查點跨鍵約束）。migration 總數 +1、應用資料表 +1）
> 前次更新：2026-11-05（指令稽核降級原因新增 `echo_incomplete_at_close`：會話結束時該輪已收到部分回顯、但 Enter 的回顯換行未抵達，記為無文字的降級列；無 migration，表數不變）
> 前次更新：2026-11-03（`20261103_executor_login_checks`：新表 `executor_login_checks`（堡壘機專用帳號最近一次測試登入的結果，每個專用帳號掛載一列，見第 78 節），只建表與一條索引、不回填、不改既有表、不設外鍵；不提供 Down；執行順序在 `20261103_change_secret_execution_method` 之後。同日 `host_account_scans.identity_mode` 開始寫入 `executor`（以專用帳號登入的盤點）、`failure_reason` 值域由 13 個增為 16 個，欄位定義不變。migration 總數 56（含 baseline）、應用資料表 90 張、全庫 93 張表）
> 前次更新：2026-11-03（`20261103_change_secret_execution_method`：`change_secret_records` 加四欄——`execution_method`（`self`／`executor_root`／`executor_sudo_nopasswd`／`executor_sudo_password`，非空、預設 `self`）、`executor_account_id`（bigint、預設 0）、`executor_username`（varchar(100)、預設空字串）、`executor_credential_id`（bigint、預設 0），記代改當下堡壘機專用帳號的快照；純加法、不回填，既有列為自改；不提供 Down；執行順序在 `20261103_asset_account_executor_source` 之後。migration 總數 55（含 baseline），表數不變：應用資料表 89 張、全庫 92 張表）
> 前次更新：2026-11-03（`20261103_asset_account_executor_source`：`asset_accounts` 加 `executor_source` 欄（`varchar(16) NOT NULL DEFAULT ''`，值域 `generate`／`inline`／`shared`／`convert`，空字串＝未記錄），記堡壘機專用帳號是怎麼設定的，供 `GET /assets/:id/executor` 的 `source` 欄讀取；純加法、不回填，既有列為空字串；執行順序在 `20261102_asset_account_purpose` 之後。migration 總數 54（含 baseline），表數不變：應用資料表 89 張、全庫 92 張表）
> 前次更新：2026-11-03（`20261102_asset_account_purpose`：`asset_accounts` 加 `purpose` 欄（`login`／`executor`，既有列取 `login`）與部分唯一索引 `idx_asset_accounts_executor`（每資產至多一筆未刪除的堡壘機專用帳號）；`credential_secret_versions.created_reason` 值域加 `generated`（平台產生的金鑰）；純加法、不回填；執行順序在 `20261102_host_account_inventory` 之後。migration 總數 53（含 baseline），表數不變：應用資料表 89 張、全庫 92 張表）
> 前次更新：2026-11-02（`20261102_host_account_inventory`：新表 `host_account_scans`（主機帳號盤點紀錄，見第 76 節）與 `host_account_findings`（每台資產每個主機帳號的最新盤點結果，見第 77 節），含三條 CHECK、未結束盤點的部分唯一索引與全域清單的部分索引；只加表與索引、不改既有表；不提供 Down。migration 總數 52（含 baseline）、應用資料表 89 張、全庫 92 張表）
> 前次更新：2026-11-02（`20261102_db_account_rotation`：`change_secret_records` 加 `transport_risk`（非空、預設空字串），記該筆處理以秘密連過目標時的傳輸風險；只加欄、無資料步驟，既有列為空字串；不提供 Down。migration 總數 51（含 baseline）、表數不變）
> 前次更新：2026-10-25（`20261101_scoped_template_builtin_keys`：`roles_builtin_key_check` 重建，值域加 `asset_admin`／`authz_admin`；只有 DDL、不建新表、不改任何列，兩個範圍化管理範本（資產管理員、授權管理員）由啟動資料步驟種入；migration 總數 +1，表數不變）
> 前次更新：2026-10-21（`change_secret_plans.authorization_state` 值域補 `needs_reconfirmation`（憑證目標計畫由只經節點範圍持有憑證改密者執行、範圍外掛載超出該版掛載上界，且計畫發起者的憑證改密沒有全系統來源時暫停）；`credential_job_authorizations` 的 `target_bound` 用途更正為批次讀取投影與由批次發起之拆分的資產上界。表結構不變，migration 與表數不變：migration 總數 49、應用資料表 87 張、全庫 90 張表）
> 前次更新：2026-10-21（合併兩項同期增量：`20261031_change_secret_scope_columns`（改密批次與背景工作授權加欄，見下一列）與審核範圍管理鍵補鍵的執行期標記 `20261030_approver_scope_management_key`（`runtimeMarkerVersions` 由三個增為四個，見再下一列，不計入 migration）；migration 總數 49、應用資料表 87 張、全庫 90 張表）
> 前次更新：2026-10-21（`20261031_change_secret_scope_columns`：`change_secret_batches` 加 `shared_credential_owner_kind`（非空、預設 `global`）與 `shared_credential_owner_node_id`（可空）兩欄，記整批同一組模式要新建的共用憑證歸屬；`credential_job_authorizations` 加 `target_mount_bound`（非空、預設空字串），記範圍化發起者儲存憑證目標計畫時的掛載上界；只加欄、不回填，既有列取預設值；不提供 Down。migration 總數 49、應用資料表 87 張、全庫 90 張表）
> 前次更新：2026-10-21（`runtimeMarkerVersions` 的成員由三個增為四個：新增審核範圍管理鍵補鍵的執行期標記 `20261030_approver_scope_management_key`，fail-close 段與 post-unseal 佇列段同步列舉；它是段 2 啟動步驟、不在 post-unseal 佇列內。表結構不變，migration 與表數不變：migration 總數 48、全庫 90 張表）
> 前次更新：2026-10-21（`20261029_credential_ownership`：`credentials` 加 `owner_kind`、`owner_node_id` 兩欄與複合索引 `idx_credentials_owner`，新表 `credential_impact_confirmations`（修改共用憑證時的範圍外影響確認，歸 asset，見第 75 節）；資料步驟只填 `owner_kind` 為 NULL 的列（共用→`global`、專用→`asset`）並在同交易內重算比對，報告以固定前綴寫入日誌；不提供 Down。migration 總數 48、應用資料表 87 張、全庫 90 張表）
> 前次更新：2026-10-20（第 7 節 `audit_logs` 補「狀態語義與拒絕細節」：授權拒絕的審計分類改由出口留下的分類標記判定，能力拒絕與範圍拒絕（對外回 404）皆記 `status=denied`，`details` 新增 `denial`、`basis`、`required`、`scope_reason`、`count` 五個鍵且不覆寫既有鍵；表結構不變，migration 與表數不變：migration 總數 47、全庫 89 張表）
> 前次更新：2026-10-20（第 65 節 `authz_state.version` 的推進來源補上資產拓撲寫入：建立資產並掛載節點（單筆與批次匯入）、資產的節點掛載集合實際改變、刪除仍有掛載的資產、節點搬移、節點刪除，各在寫入交易內至多推進一次；改名、改描述、掛載集合不變的更新與節點建立不推進。表結構不變，migration 與表數不變：migration 總數 47、全庫 89 張表）
> 前次更新：2026-10-20（合併兩項同期增量：`20261027_credential_host_identity`（見下一列；新表 `credential_host_identity_confirmations` 的說明移為第 74 節）與 `20261028_user_release_guidance`（第 73 節），migration 依版本順序 20261027 在 20261028 之前；總覽的表數敘述更新為應用資料表 86 張、增量 migration 建 42 張、全新安裝共 89 張，增量建表清單補上 `credential_host_identity_confirmations`；migration 總數 47、全庫 89 張表）
> 前次更新：2026-10-20（總覽與第 28 節的表數敘述更正為現況：應用資料表 85 張、增量 migration 建 41 張、全新安裝共 88 張，並逐一列出增量建的表；表結構不變，migration 與表數不變：migration 總數 46、全庫 88 張表）
> 前次更新：2026-10-19（`20261027_credential_host_identity`：`asset_host_keys` 加主機信任世代 `trust_generation`；`change_secret_candidates`、`credential_rotation_members` 各加主機身分綁定欄（`host_key_binding`、`host_key_transport` 等）與停止通知去重鍵，成員另加派送標記 `secret_sent_at`；新表 `credential_host_identity_confirmations`（逐工作、只驗證的人工承接紀錄，無外鍵，歸 asset，見第 74 節）；資料步驟只對升級前成員保守寫入派送標記，快照欄不回填；失權後有限驗證改為比對工作綁定的主機身分）
> 前次更新：2026-10-19（`20261028_user_release_guidance`：新表 `user_release_guidance`（使用者對某個說明版本的關閉紀錄，複合主鍵 `(user_id, notice_version)`，`user_id` 外鍵指向 `users` 並隨帳號列刪除而刪除，歸 identity，見第 73 節），只建表、不回填、不改既有表；第 72 節補上現已有唯讀端點讀取抬升紀錄；migration 總數 46、全庫 88 張表）
> 前次更新：2026-10-19（第 67 節 `role_permissions` 的對外寫入口敘述更正為現況；表結構與欄位不變，migration 與表數不變）
> 前次更新：2026-10-18（`20261026_security_policy_floor_raises`：新表 `security_policy_floor_raises`（升級時把存量過低的資料保留值抬升到下限的紀錄，歸 policy，見第 72 節），只建表、不回填、不改既有表；migration 總數 45、全庫 87 張表）
> 前次更新：2026-10-18（`20261025_host_key_mismatch`：新表 `asset_host_key_mismatches`（連線時出現過、與記錄不符且尚未確認的主機金鑰觀察，唯一索引 `(asset_id, observed_fingerprint)`，歸 asset，見第 13a 節），不回填；主機金鑰不符改為依路徑處置、記錄不自動覆蓋，超級管理者可採用觀察指紋；migration 總數 44、全庫 86 張表）
> 前次更新：2026-10-18（`20261022_credential_job_authorization` 同一未發版 migration 內補欄：`credential_rotation_members` 加 `requeued_by`、`requeued_by_name`、`requeued_authz_version`、`requeued_at`（逐台補跑重新排入的操作者、當時通過的權限世代與時刻，與狀態轉移同交易落列；之後每次派送另以重排者重驗）；不新增 migration，表數與索引數不變）
> 前次更新：2026-10-18（`20261024_system_alert_delivery_key`：`system_alert_outbox` 加 `delivery_key`（32 個十六進位字元的隨機投遞識別，唯一索引 `idx_system_alert_outbox_delivery_key`），既有列各回填一個值；送給收端的投遞識別改用它，還原後不再與還原前發出的識別重複；migration 總數 43、全庫 85 張表不變）
> 前次更新：2026-10-18（合併後：`20261018_checkpoint_v4_attestation`（檢查點第四版載荷，`audit_checkpoints`／`audit_checkpoint_trims` 加卸欄與一條部分索引）與 `20261022_credential_job_authorization`、`20261023_credential_recovery_alert` 並存，執行序為 v4 在 `20261020_mapping_observation_times` 之後、`20261022_credential_job_authorization` 之前；migration 總數 42（baseline 之後增量 41）、全庫 85 張表；版本一覽、升級注意三類清單與總數同步；`20261022_credential_job_authorization` 一列的 Down 欄補回；各項說明見下列）
> 前次更新：2026-10-18（`20261023_credential_recovery_alert`：`change_secret_candidates`、`credential_rotation_members` 各加可空的 `recovery_alerted_at`（失權後有限驗證的告警去重，每個候選、每個輪替成員只發一次）；只加欄、不回填；migration 總數 41、全庫 85 張表不變；另把 `20261022_credential_job_authorization` 補進版本一覽的條數與升級注意的分類）
> 前次更新：2026-10-18（合併兩項增量：`20261018_checkpoint_v4_attestation`（檢查點第四版載荷，`audit_checkpoints`／`audit_checkpoint_trims` 加卸欄與一條部分索引）與 `20261022_credential_job_authorization`（`credential_job_authorizations` 一張表與憑證工作加欄）並存；migration 總數 41、全庫 85 張表；兩項說明見下兩列）
> 前次更新：2026-10-18（`20261018_checkpoint_v4_attestation`：`audit_checkpoints` 加 `perm_origin`、卸下 `perm_signature`、加部分索引 `idx_audit_checkpoints_perm_trace`；`audit_checkpoint_trims` 加 `format`、`perm_history`、`unverified_count`；檢查點第四版載荷把權限附證納入檢查點自己的簽章；migration 總數 40、全庫 84 張表不變）
> 前次更新：2026-10-18（合併憑證背景工作授權：`20261022_credential_job_authorization`（`credential_job_authorizations` 一張表，計畫／批次／輪替／候選與輪替成員加欄，說明見下一列）與先前合併的各項增量 `20261017_permission_state_event_integrity`、`20261017_role_definitions`、`20261018_system_security_alerts`、`20261019_asset_host_key_address`、`20261020_mapping_observation_times` 並存；migration 總數 40、全庫 85 張表；各項說明見下列）
> 前次更新：2026-10-17（`20261022_credential_job_authorization`：`change_secret_candidates`、`credential_rotation_members` 各加 `target_fingerprint` 目標指紋欄（同一未發版 migration 內補欄，不新增 migration）；新表 `credential_job_authorizations`（歸 asset，不可變授權脈絡）；`change_secret_plans` 加 `authorization_id`／`authorization_state`／`revision`；`change_secret_batches`／`credential_rotations`／`change_secret_candidates` 加 `authorization_id`；`credential_rotation_members` 加 `dispatch_claimed_at`／`dispatch_authz_version`；資料步驟回填已啟用排程計畫的發起者；`credential_job_authorizations` 加 `restore_generation`）
> 前次更新：2026-10-17（合併同日各項增量：`20261017_permission_state_event_integrity`、`20261017_role_definitions`、`20261018_system_security_alerts`（`system_alert_details`／`system_alert_outbox`／`system_alert_severity_overrides` 三張表）、`20261019_asset_host_key_address`（`asset_host_keys` 加三欄與一條索引）、`20261020_mapping_observation_times`（`user_channel_observations`）；migration 總數 39、全庫 84 張表；各項說明見下列）
> 前次更新：2026-10-17（`20261019_asset_host_key_address`：`asset_host_keys` 加 `host`、`port`、`reset_pending` 三欄與 (host, port) 索引 `idx_asset_host_keys_address`，依撥號位址回填（含已軟刪資產）；migration 總數 +1；同日 `20261017_permission_state_attestation`：新表 `permission_state_events`（歸 audit）；`audit_checkpoints` 加 `perm_*` 六欄；`authz_state` 加 `restore_*` 五欄；`refresh_tokens`／`agent_tokens`／`asset_authorizations` 各加 `restore_generation`；migration 總數 35、全庫 80 張表；同日 `20261017_role_definitions`：`roles` 加 `definition_version`、`template_role_id`，`roles_builtin_key_check` 值域加 `identity_admin`／`security_admin`；新表 `role_permissions`；種兩個鎖定範本；`authz_state` 不再是只有寫入端）
> 前次更新：2026-10-17（`20261017_permission_state_attestation`：新表 `permission_state_events`（歸 audit）；`audit_checkpoints` 加 `perm_*` 六欄；`authz_state` 加 `restore_*` 五欄；`refresh_tokens`／`agent_tokens`／`asset_authorizations` 各加 `restore_generation`；migration 總數 35、全庫 80 張表；同日 `20261017_role_definitions`：`roles` 加 `definition_version`、`template_role_id`，`roles_builtin_key_check` 值域加 `identity_admin`／`security_admin`；新表 `role_permissions`；種兩個鎖定範本；`authz_state` 不再是只有寫入端）
> 前次更新：2026-10-17（`20261017_permission_state_event_integrity`：`permission_state_events` 加 `integrity_hmac`、`key_version` 兩欄（逐列完整性驗證碼，與 `audit_logs` 同一組完整性密鑰），既有列不回填；migration 總數 35、全庫 79 張表不變）
> 前次更新：2026-10-16（`20261017_permission_state_attestation`：新表 `permission_state_events`（歸 audit）；`audit_checkpoints` 加 `perm_*` 六欄；`authz_state` 加 `restore_*` 五欄；`refresh_tokens`／`agent_tokens`／`asset_authorizations` 各加 `restore_generation`；migration 總數 34、全庫 79 張表；`authz_state` 不再是只有寫入端）
> 前次更新：2026-10-16（`20261016_authz_permission_model`：`roles` 加 `builtin_key`、`user_roles` 加 `scope_kind`；新表 `user_group_roles`／`role_binding_nodes`／`authz_state`；migration 總數 33、全庫 78 張表；同日修正權限版本推進範圍的描述、遷移報告讀取的表、CHECK 條數）
> 前次更新：2026-10-11（`policy_clause_controls.comparator` 值域加 `signoff_record`（只供內建組，PCI DSS 10.4.1 改用）；不加表、不加 migration）
> 前次更新：2026-10-11（`20261012_daily_review_signoff`：`daily_review_logs` 加所屬日起訖、簽核時刻、時區、準時期限、遲簽與延遲原因、涵蓋方式、來源狀態、啟用依據等 11 欄並回填；新表 `security_policy_history`；政策鍵 `daily_review_timezone`；migration 總數 32、全庫 75 張表）
> 前次更新：2026-09-30（`20260930_identity_group_mappings` 加外部群組字典、使用者群組規則與兩類逐規則支持；`user_group_members.manual` 與角色規則字典外鍵）
> 前次更新：2026-09-29（`notification_channels` 加 `min_severity` 推送門檻欄與 CHECK，migration `20260929_notification_channel_min_severity`；ER 圖補 `language`、`min_severity`；migration 總數 30）
> 前次更新：2026-09-23（群組宣告名與 `groups` scope 段：Entra issuer 不觸發確認與狀態警告，無 migration）
> 前次更新：2026-09-23（Migration 版本一覽依 `migrations` 陣列補齊為 29 列並按執行序排列；增量建表數更正為 23 張、全庫 70 張；升級耗時依各條 Up 的實際動作重新分類）
> 前次更新：2026-09-23（agent_tool_calls 新增 args_sealed／args_retained、command_alerts.kind 加 sensitive_reveal；agent 帳本／報告／探測事件、v3 檢查點、規則主體與 16 條種子；agent_token_name 快照）
> 前次更新：2026-09-21（多項存取任務：access_request_items、執行者／關閉時刻、逐項票證與核准記錄）
> 前次更新：2026-09-21（users 主體欄、agent_tokens、sessions 關聯；稽核 action 擴為 varchar(32)）
> 前次更新：2026-09-21（輸出面敏感資料規則：增量加 direction、14 條種子、輸出告警計數與掃描停用稽核）
> 前次更新：2026-09-15（指令稽核降級原因新增 `input_without_command`，無 migration）
> 前次更新：2026-09-13（委託拓撲：新表 `kek_topologies`（單列），migration `20260913_kek_topology`）
> 前次更新：2026-09-13（DEK 快取存活期政策鍵 `dek_cache_ttl_seconds`，無 migration，政策鍵表加一列）
> 前次更新：2026-09-09（政策組與合規對照：新表 `policy_groups`／`policy_clauses`／`policy_clause_controls`／`policy_clause_annotations`，一條唯一索引 `idx_policy_clause_controls_group_key`，migration `20260909_policy_groups`）
> 前次更新：2026-09-08（外部群組對角色映射：新表 `group_role_mappings`／`user_role_mappings`，`user_roles` 加 `source` 欄，`ldap_directories` 加 `attr_group`，`oidc_providers` 加 `groups_claim` 與宣告對應三欄，`users` 加群組觀測快照三欄，migration `20260908_group_role_mapping`）
> 再前次更新：2026-09-07（角色指派納入檢查點：`audit_checkpoints` 加 `role_state_hash`／`role_state_snapshot`／`role_state_count`／`role_state_reconciled` 四個可空欄，migration `20260908_role_state_checkpoint`）

> 資料來源：`backend/internal/database/baseline_schema_{identity,asset,authz,audit,platform}.go`
> **加上其後的增量 migration**（`migration_audit_export_jobs.go`、`migration_evidence_offsite.go`、`migration_source_ip_forensics.go`、`migration_db_query_console.go`、`migration_rotation_evidence_report.go`、`migration_security_policies_value_text.go`、`migration_windows_local_account_rotation.go`、`migration_account_batch_rotation.go`、`migration_credential_library.go`、`migration_credential_library_contract.go`、`migration_role_state_checkpoint.go`、`migration_group_role_mapping.go`、`migration_policy_groups.go`、`migration_kek_topology.go`、`migration_identity_agent_principal.go`）——
> 兩段串接即 `migrations.go` 的 `schemaDDLStatements()`，那才是 schema 的**唯一事實源**、
> `backend/internal/database/baseline_seed.go`（內建告警規則種子）、`backend/internal/model/*.go`（欄位語義與 JSON 形狀）、
> `backend/internal/database/database.go` 的 `schemaParityModels`（`schemaDDLStatements()` 必須對得上的 model 清單，**只被驗證、不被執行**）。
> **索引與約束以 `schemaDDLStatements()` 的 DDL 為準**：schema 的唯一事實源是 baseline（`20260816_schema_baseline`）
> **加其後全部增量 migration** 的 DDL 串接；只看 baseline 會讓增量建的表與增量加的欄整張脫離射程
> （parity 守衛因此也解析同一串接，見 `schema_parity_test.go`）。
> 開機不跑 `AutoMigrate`，且 baseline 與各增量的 DDL **一律無條件**（產品程式碼中唯一的 `IF NOT EXISTS`
> 是 `schema_migrations` 自身的 bootstrap 建表）。在非空 schema 上跑 baseline 會立刻失敗，不會靜默 no-op，
> 因此不存在「宣告與現實分岔」的空間。
>
> **逐表欄位表的第 4 欄是 JSON 序列化名，不是資料庫欄名。** 兩者多數相同，但 GORM 的
> `NamingStrategy` 對連續大寫縮寫的斷詞與直覺不同（`DBCACert` → `dbca_cert`，**不是** `db_ca_cert`
> ——`DB` 與 `CA` 都不在 GORM 的 initialism 清單內），且 model 可另給 `json:` 別名。
> **只有兩個持久化欄位的 JSON 名與資料庫欄名不一致**，皆已於該列就地標註：
> `assets.dbca_cert`（JSON `db_ca_cert`）與 `audit_logs.duration`（JSON `duration_ms`）。
> 其餘不一致全部落在 DTO／請求結構，不對應任何資料表。
> **寫 SQL 時一律以 baseline 的 `CREATE TABLE` 為準，不要拿本欄或 API 文件的欄名去查表。**
>
> 相關文件：API 參考見 [API_SPEC.md](API_SPEC.md)；各能力行為規格見 `openspec/specs/`；動到 model 或 baseline 時須同步本文件（見 [CONTRIBUTING.md](../CONTRIBUTING.md)）。

---

## 總覽

**應用資料表由單一 baseline 加有序增量 migration 建立**，不以 AutoMigrate 建正式 schema。
該欄只標註 baseline 於建表當下一併建立、且**承載資料層不變式**的 CHECK 與 partial unique index
——那些是「拿掉不會有任何測試變紅、但會讓不合法的列寫得進去」的東西。

| 模型 | 表名 | 建表來源 | 說明 |
|------|------|----------|------|
| User | `users` | baseline（`idx_users_username`／`idx_users_email` 兩條 partial unique）＋增量 `20260826_source_ip_forensics` 加 `allowed_cidrs` 欄＋增量 `20260908_group_role_mapping` 加群組觀測快照三欄 | 系統用戶（含 LDAP 標記、MFA/TOTP、帳號鎖定/強制改密/閒置停用豁免、允許來源網段、群組觀測快照） |
| AgentToken | `agent_tokens` | 增量 `20260921_identity_agent_principal`；token_hash 唯一索引＋增量 `20261017_permission_state_attestation` 加 `restore_generation` 欄 | agent 憑證雜湊、失效狀態與簽發時的還原世代 |
| APIToken | `api_tokens` | 增量 `20261113_api_tokens`；`token_hash` 唯一索引、`(user_id, revoked_at)` 索引，外鍵指向 `users` | 人類帳號為自己建立的管理 API 憑證；只存明文摘要（見第 80 節） |
| APITokenRole | `api_token_roles` | 增量 `20261113_api_tokens`，複合主鍵，token 刪除時 cascade | 建立時授權的角色集合（見第 81 節） |
| WebAuthnCredential | `webauthn_credentials` | 增量 `20261201_webauthn`；`credential_id` 唯一索引、`user_id` 索引，外鍵指向 `users`（隨帳號刪除） | 帳號登錄的 passkey（見第 83 節） |
| WebAuthnChallenge | `webauthn_challenges` | 增量 `20261201_webauthn`；`challenge_hash` 唯一索引、`(user_id, flow_binding, purpose)` 唯一索引、`expires_at` 索引，用途 CHECK | passkey 儀式的短效挑戰值（見第 84 節） |
| ExecutorHostProvision | `executor_host_provisions` | 增量 `20261222_executor_host_jobs`；主鍵為掛載識別、外鍵隨掛載刪除，來源、狀態、標記形狀三條 CHECK | 專用帳號在主機上的佈署紀錄（見第 85 節） |
| ExecutorHostJob | `executor_host_jobs` | 同上；`initiated_by` 索引，動作、鑰匙取得方式、狀態、台數與來源限定的兩個選擇共六條 CHECK | 專用帳號主機動作的工作（見第 86 節） |
| ExecutorHostJobItem | `executor_host_job_items` | 同上；同一資產未結束項目的部分唯一索引、`(job_id, status)` 與 `(status, id)` 索引，狀態、登入帳號來源與移除對象來源三條 CHECK，外鍵隨工作刪除 | 工作中的逐台項目（見第 87 節） |
| AgentToolCall | `agent_tool_calls` | 增量 `20260921_agent_audit_ledger`，UNIQUE user_id/seq 與五項 CHECK | 兩階段呼叫帳本、列級 HMAC 與 v3 聚合 |
| AgentTaskReport | `agent_task_reports` | 同上，UNIQUE request/version | 不可變報告版本 |
| AgentProbeEvent | `agent_probe_events` | 同上，class CHECK | 三分類範圍外引用 |
| AgentVisibilityExposure | `agent_visibility_exposures` | 增量 `20260921_agent_visibility_exposures`，複合主鍵 | 主體曾獲告知識別字的事實 |
| Role | `roles` | baseline＋增量 `20261016_authz_permission_model` 加 `builtin_key` 欄與一條部分唯一索引、一條 CHECK＋增量 `20261017_role_definitions` 加 `definition_version`、`template_role_id` 並放寬該 CHECK 值域 | 角色定義；`builtin_key` 非空者為鎖定的內建範本（`super_admin`／`auditor`／`user`／`approver`／`identity_admin`／`security_admin`／`asset_admin`／`authz_admin`） |
| RolePermission | `role_permissions` | 增量 `20261017_role_definitions`，複合主鍵，外鍵 `fk_role_permissions_role` | 自訂角色的明列權限鍵集合（見第 67 節） |
| UserRole | `user_roles` | baseline＋增量 `20260908_group_role_mapping` 加 `source` 欄＋增量 `20261016_authz_permission_model` 加 `scope_kind` 欄 | 用戶-角色關聯表（M2M，由 baseline 顯式建表；`source` 記這一列是管理者指派、外部群組映射賦予，還是兩者並存） |
| UserGroup | `user_groups` | baseline | 使用者群組（授權主體分組，與 RBAC 角色正交） |
| UserGroupMember | `user_group_members` | baseline＋`20260930_identity_group_mappings` 加 `manual` | 用戶-群組有效成員投影；手動與逐規則映射支持的聯集 |
| UserChannelObservation | `user_channel_observations` | 增量 `20261020_mapping_observation_times`，複合主鍵，外鍵 `fk_user_channel_observations_user` | 逐（帳號，通道）最近一次已知群組觀測時間，有界重新驗證的依據（見第 71 節） |
| UserGroupRole | `user_group_roles` | 增量 `20261016_authz_permission_model`，複合主鍵 | 使用者群組 × 角色指派（見第 63 節） |
| RoleBindingNode | `role_binding_nodes` | 同上，複合主鍵 | 範圍為節點的指派所涵蓋的節點（見第 64 節） |
| AuthzState | `authz_state` | 同上，單列 CHECK＋增量 `20261017_permission_state_attestation` 加 `restore_*` 五欄 | 權限版本、權限模型遷移報告、還原世代與最近一次還原交易（見第 65 節） |
| PermissionStateEvent | `permission_state_events` | 增量 `20261017_permission_state_attestation`，`seq` 唯一索引、`kind` CHECK＋增量 `20261017_permission_state_event_integrity` 加 `integrity_hmac`、`key_version` | 權限狀態的可重放變更事件，歸稽核模組（audit）（見第 66 節） |
| CredentialJobAuthorization | `credential_job_authorizations` | 增量 `20261022_credential_job_authorization`，`idx_credential_job_authorizations_source`＝`(source_kind, source_id)`、`source_kind` CHECK | 背景工作的發起者授權脈絡（不可變列；見文末「憑證背景工作授權增量」） |
| Asset | `assets` | baseline（`idx_assets_name` partial unique）＋增量 `20260826_db_query_console` 加 `allowed_databases` 欄＋增量 `20260904_windows_local_account_rotation` 加改密通道六欄＋增量 `20261225_executor_token_access` 加位址來源三欄 | 遠端資產（SSH/RDP/VNC/DB CLI/K8s） |
| AssetAccount | `asset_accounts` | baseline（`idx_asset_accounts_default`＝一資產至多一預設、`idx_asset_accounts_username`＝軟刪列不佔名，兩條 partial unique）＋增量 `20260903_rotation_evidence_report` 加 `credential_group` 欄與其索引＋增量 `20260906_credential_library` 加 `credential_id`／`effective_version_id` 與 `idx_asset_accounts_credential` partial unique＋增量 `20260906_credential_library_contract` 卸下兩個密文欄與群組索引＋增量 `20261102_asset_account_purpose` 加 `purpose` 欄與 `idx_asset_accounts_executor` partial unique＋增量 `20261103_asset_account_executor_source` 加 `executor_source` 欄 | 憑證掛載列（這台以哪筆憑證登入、就位在哪一版；本表不再持有密文，至多一 default） |
| Credential | `credentials` | **增量 `20260906_credential_library`（非 baseline）**（`idx_credentials_shared_name` partial unique＝共用名稱唯一且軟刪後可重用） | 登入秘密的唯一真相（範圍、帳號名、秘密型別、協定族、輪替指標） |
| CredentialSecretVersion | `credential_secret_versions` | **增量 `20260906_credential_library`（非 baseline）**（`(credential_id, version_no)` 唯一） | 憑證的**不可變**密文版本；`password_enc`／`private_key_enc` 登記於 `envelopeMigrationTargets` |
| CredentialRotation | `credential_rotations` | **增量 `20260906_credential_library`（非 baseline）** | 一次輪替（整組或拆分）的狀態與密碼策略 |
| CredentialRotationMember | `credential_rotation_members` | **增量 `20260906_credential_library`（非 baseline）**（`(rotation_id, account_id)` 唯一） | 輪替的逐掛載成員（七態狀態機＋四個快照欄；增量 `20261027_credential_host_identity` 加主機身分綁定欄與派送標記 `secret_sent_at`，見第 51 節） |
| AssetGroup | `asset_groups` | baseline（`idx_asset_groups_sibling_name` 同層唯一，partial unique 表達式索引） | 資產節點樹（parent_id 自參照、同層唯一） |
| AssetNode | `asset_nodes` | baseline | 資產×節點成員（多歸屬 M2M） |
| Session | `sessions` | baseline＋增量 `20260825_evidence_offsite`（離機指標欄與兩條部分索引）、`20260826_source_ip_forensics`（`idx_sessions_client_ip_start`）、`20260826_db_query_console`（`db_console` 欄） | 連線會話（含 K8s 快照、斷線原因、帳號快照、主控台標記） |
| AssetAuthorization | `asset_authorizations` | baseline（CHECK `chk_auth_target`＋`chk_authz_subject_xor`；四條 partial unique）＋增量 `20261017_permission_state_attestation` 加 `restore_generation` 欄 | 資產授權（主體 user XOR user_group、客體 asset XOR asset_group、時效窗、source 來源標記、臨時授權的簽發世代） |
| AccessRequest | `access_requests` | baseline（`idx_access_request_pending_dedup` partial unique） | 連線申請單（三段存取政策核准流，CAS 狀態機） |
| ApproverScope | `approver_scopes` | baseline（CHECK `chk_approver_scope_actor`＋`chk_approver_scope_target`；八條 partial unique） | approver 審核範圍（資產/節點/申請人/使用者群組四維恰一） |
| AccessRequestItem | `access_request_items` | 增量 `20260921_access_request_items`／`20260921_access_request_item_decisions` | 任務項、逐項核准與票證、政策快照 |
| AccessRequestApproval | `access_request_approvals` | baseline | 申請項核准逐票記錄（quorum，同項同人唯一） |
| AuditLog | `audit_logs` | baseline＋`20260921_agent_audit_actions` 擴 action 至 varchar(32) | 稽核日誌（不可變） |
| SessionCommand | `session_commands` | baseline（CHECK `session_commands_degraded_no_text`）＋增量 `20260826_db_query_console`（十一個結果事實欄、三條 CHECK、三個部分索引） | 指令與查詢語句稽核記錄（文字終端重組列＋查詢主控台執行單位列，以 `result_status` 是否為空區分） |
| AlertRule | `alert_rules` | baseline（CHECK action／severity；`uniq_alert_rules_name` 唯一索引＝種子 `ON CONFLICT` 的衝突目標）＋`baseline_seed.go` baseline 12 條輸入＋direction 增量 2 條輸出，再加 subject 增量 2 條 agent/input/block，共 16 條內建規則 | 輸入指令告警/阻斷與輸出敏感資料告警規則 |
| CommandAlert | `command_alerts` | baseline（CHECK severity／kind／kind↔rule_id；**刻意無 FK**——rule_id/session_id 為觸發快照冗餘，規則改名或刪除不得破壞歷史告警） | 危險指令告警記錄（含審閱處置欄位） |
| SystemAlertDetail | `system_alert_details` | 增量 `20261018_system_security_alerts`，主鍵即 `command_alerts.id`（外鍵級聯刪除） | 系統安全告警的結構化明細（見第 68 節） |
| NotificationDelivery | `system_alert_outbox` | 同上＋增量 `20261024_system_alert_delivery_key` 加 `delivery_key` 與唯一索引＋增量 `20261120_notification_delivery_layer` 改為所有通知類別共用（新欄、帶快照與不帶快照兩條約束）＋`20261121_notification_delivery_last_failed`／`20261121_notification_delivery_ended_at` 各加一欄＋`20261121_targeted_notification` 加收件對象與收件人 | 所有通知類別的逐目的地持久待投遞紀錄（見第 69 節） |
| NotificationMessage | `notification_messages` | 增量 `20261120_notification_delivery_layer` | 指令告警與系統事件的通知內容（見第 82 節） |
| SystemAlertSeverityOverride | `system_alert_severity_overrides` | 同上，主鍵為類型鍵、分級 CHECK | 系統安全告警的逐類型分級覆寫（見第 70 節） |
| NotificationChannel | `notification_channels` | baseline（CHECK type／language）＋`20260929_notification_channel_min_severity`（`min_severity`＋CHECK）＋`20261120_notification_delivery_layer`（型別加 `slack_app`、四個新欄）＋`20261121_targeted_notification`（對個人派送兩欄、CHECK 與部分唯一索引） | 告警 webhook 通知通道 |
| ClipboardEvent | `clipboard_events` | baseline | RDP/VNC 剪貼簿內容留存（內容信封加密，`content_enc` 登記於 `envelopeMigrationTargets`；另存 `content_length`／`content_status`） |
| AssetHostKey | `asset_host_keys` | baseline＋增量 `20261019_asset_host_key_address` 加 `host`、`port`、`reset_pending` 與 `(host, port)` 索引＋增量 `20261027_credential_host_identity` 加 `trust_generation` | SSH host key TOFU 記錄（帶撥號位址與主機信任世代） |
| AssetHostKeyMismatch | `asset_host_key_mismatches` | 增量 `20261025_host_key_mismatch`（含唯一索引 `(asset_id, observed_fingerprint)`） | 連線時出現過、與記錄不符且尚未確認的主機金鑰觀察（見第 13a 節） |
| SecurityPolicyFloorRaise | `security_policy_floor_raises` | 增量 `20261026_security_policy_floor_raises`（只建表，主鍵為 bigserial） | 保留下限的升級抬升紀錄（見第 72 節） |
| UserReleaseGuidance | `user_release_guidance` | 增量 `20261028_user_release_guidance`（只建表，複合主鍵 `(user_id, notice_version)`，外鍵 `fk_user_release_guidance_user` 隨帳號列刪除而刪除） | 使用者對說明版本的關閉狀態（見第 73 節） |
| CredentialHostIdentityConfirmation | `credential_host_identity_confirmations` | 增量 `20261027_credential_host_identity`（主鍵 bigserial，唯一索引 `(kind, job_id, revision)`，無外鍵） | 逐工作、只驗證的主機身分人工承接紀錄（見第 74 節） |
| Snippet | `snippets` | baseline | 使用者命令片段 |
| ChangeSecretPlan | `change_secret_plans` | baseline＋增量 `20260903_rotation_evidence_report` 加 `max_age_days` 欄＋增量 `20260906_credential_library` 加 `target_kind`／`target_credential_id` | 改密計劃（目標為資產集×帳號範圍，或一筆憑證的全部掛載） |
| ChangeSecretRecord | `change_secret_records` | baseline＋增量 `20260905_account_batch_rotation` 加 `batch_id` 欄與索引＋增量 `20260906_credential_library` 加三個憑證快照欄＋增量 `20261102_db_account_rotation` 加 `transport_risk` 欄＋增量 `20261103_change_secret_execution_method` 加執行方式與專用帳號快照四欄 | 改密執行記錄 |
| ChangeSecretCandidate | `change_secret_candidates` | baseline＋增量 `20260905_account_batch_rotation` 加 `batch_id`／`shared_group` 欄＋增量 `20260906_credential_library` 加三個憑證快照欄＋增量 `20260906_credential_library_contract` 卸下 `shared_group`＋增量 `20261027_credential_host_identity` 加主機身分綁定欄 | 未驗證候選憑證（一帳號至多一筆，`account_id` 唯一）。`password_enc`／`private_key_enc` 登記於 `envelopeMigrationTargets` |
| ChangeSecretBatch | `change_secret_batches` | 增量 `20260905_account_batch_rotation`＋增量 `20260906_credential_library_contract` 卸下 `shared_group` | 以帳號為主軸的批次改密（一列一次批次；不存任何密碼） |
| SecurityPolicy | `security_policies` | baseline | PCI 安全政策 key-value |
| PolicyGroup | `policy_groups` | **增量 `20260909_policy_groups`（非 baseline）**（主鍵為組代號字串） | 政策組（一份對照條文的容器；內建組隨產品版本發布，自建組由機構維護） |
| PolicyClause | `policy_clauses` | **增量 `20260909_policy_groups`（非 baseline）**（複合主鍵 `(group_code, clause_no)`） | 政策組內的一條條文（三種型別；升級移除只標記 `removed_in_version` 不刪列） |
| PolicyClauseControl | `policy_clause_controls` | **增量 `20260909_policy_groups`（非 baseline）**（`idx_policy_clause_controls_group_key`＝`(group_code, policy_key)` 唯一） | 條文對單一安全設定鍵的要求（一條條文可對多鍵；同組同鍵至多一條） |
| PolicyClauseAnnotation | `policy_clause_annotations` | **增量 `20260909_policy_groups`（非 baseline）**（複合主鍵 `(group_code, clause_no)`） | 機構掛在條文上的備註與人工確認記錄（**刻意無 FK**——條文被標記移除後備註仍須存在且可讀） |
| KEKTopology | `kek_topologies` | **增量 `20260913_kek_topology`（非 baseline）**（`kek_topologies_singleton_check` CHECK ＋ `idx_kek_topologies_singleton` unique，兩道合起來才保證單列） | 委託模式的**非秘密**拓撲：主金鑰送去哪裡解（服務商、保管處位址、Transit 金鑰名、角色識別、服務區域）。**全部欄位明文且不得改為信封加密欄**——讀取時點在已封存狀態，受信封保護的欄位在那個時點解不出來。秘密不在本表 |
| PasswordHistory | `password_histories` | baseline | 密碼歷史，防重用（PCI 8.3.7） |
| RefreshToken | `refresh_tokens` | baseline＋增量 `20261017_permission_state_attestation` 加 `restore_generation` 欄 | Web 會話 refresh 憑證（PCI 8.2.8） |
| AccessReview | `access_reviews` | baseline | 週期性存取複審簽核（不可變，PCI 7.2.4） |
| DailyReviewLog | `daily_review_logs` | baseline＋增量 `20261012_daily_review_signoff` 加 11 欄並回填 | 每日審閱簽核（PCI 10.4.1）；所屬日與簽核時刻分欄 |
| SecurityPolicyHistory | `security_policy_history` | 增量 `20261012_daily_review_signoff` | 標了「保留歷史」的安全政策鍵（`daily_review_enabled`、`daily_review_timezone`）的每一次變更 |
| AuditFailureEvent | `audit_failure_events` | baseline（`idx_failure_events_single_open`＝一機制至多一未結案失敗區間，partial unique） | 稽核機制失效事件（PCI 10.7.2/10.7.3） |
| SyslogSetting | `syslog_settings` | baseline | syslog 轉發設定（PCI 10.3.3） |
| ExportSigningKey | `export_signing_keys` | baseline | 匯出簽章金鑰（PCI 10.3.4） |
| IntegrityBaseline | `integrity_baselines` | baseline | 完整性啟用基準（PCI 10.3.4） |
| AuditCheckpoint | `audit_checkpoints` | baseline＋增量 `20261017_permission_state_attestation` 加 `perm_*` 六欄＋增量 `20261018_checkpoint_v4_attestation` 加 `perm_origin`、卸 `perm_signature`、建部分索引 `idx_audit_checkpoints_perm_trace` | 稽核檢查點鏈（id 區間聚合＋鏈接＋Ed25519 簽章，偵測「列被刪」；第四版起權限附證在簽章載荷之內） |
| CheckpointSigningKey | `checkpoint_signing_keys` | baseline | 檢查點鏈簽章鑰（Ed25519，自始帶版本欄；`private_key_enc` 登記於 `envelopeMigrationTargets`） |
| AuditCheckpointTrim | `audit_checkpoint_trims` | baseline＋增量 `20261018_checkpoint_v4_attestation` 加 `format`、`perm_history`、`unverified_count` | 檢查點鏈修剪記錄（殘鏈的新起點錨定，不可變；刻意獨立於 audit_logs——留痕會過期，錨定不會） |
| AuditChainVerifyState | `audit_chain_verify_states` | baseline | 檢查點鏈兩層自動驗證的營運狀態（單列，ID 恆為 1；兩層各記最近執行時點、滾動重驗位置、未結案失敗區間集合）。**營運狀態非證明**：不在鏈的覆蓋範圍內，具 DB 寫入權者可改 |
| AuditRetentionWatermark | `audit_retention_watermarks` | baseline（`class` 唯一索引；**無 `deleted_at`**——本表永不刪除） | 保留期清除水位（每類別一列，永久保留；調查工作台的 `present`／`purged` 三態來源） |
| AuditExportJob | `audit_export_jobs` | **migration（增量 `20260824_audit_export_jobs`，非 baseline）**＋增量 `20260903_rotation_evidence_report` 加 `kind` 欄與 `(kind, status)` 索引 | 匯出工作單追蹤（純狀態表，非證據；種類分流：證據包綁申請者本人並以部分唯一索引去重，輪替證據報告為共用產物） |
| UserSourceIP | `user_source_ips` | **migration（增量 `20260826_source_ip_forensics`，非 baseline）** | 帳號×來源位址的「已見」基準（新來源位址告警的判定依據，**非證據**、不受保留政策清除；複合主鍵，刻意無 FK） |
| OffsiteProfile | `offsite_profiles` | **migration（增量 `20260825_evidence_offsite`，非 baseline）**（CHECK `offsite_profiles_singleton_check`＋`offsite_profiles_credential_mode_check`；`idx_offsite_profiles_current` partial unique＝現行世代至多一列） | 離機儲存的設定世代目錄（每列一個世代，連線參數＋憑證模式）；`credentials_enc` 登記於 `envelopeMigrationTargets` |
| OffsiteObject | `offsite_objects` | **migration（增量 `20260825_evidence_offsite`，非 baseline）**（`uniq_offsite_objects_owner_generation` 唯一索引＋兩條 partial index） | 離機保管帳冊（每個上傳目標一列，遠端物件的身分與狀態機；**帳冊即佇列**） |
| RotationReportSchedule | `rotation_report_schedules` | **migration（增量 `20260903_rotation_evidence_report`，非 baseline）**（`idx_rotation_report_schedules_name` 唯一索引） | 輪替證據報告排程（一列一排程；`period_anchor` 使連續兩期的記錄區間首尾相接） |
| DataKey | `data_keys` | baseline（`idx_data_keys_purpose_version_kek`＝同 slot 至多一列帶材料，partial unique） | 信封加密金鑰表（KEK 包裹的 DEK/HMAC 鑰）；`kek_id`／`kek_retired_by` 為 `varchar(255)` 以容納外部金鑰引用（KMS ARN） |
| TransmissionConsent | `transmission_consents` | baseline | 傳輸風險同意記錄（per user×asset） |
| OIDCProvider | `oidc_providers` | baseline（`idx_oidc_providers_identity_domain` partial unique）＋增量 `20260908_group_role_mapping` 加 `groups_claim` 與宣告對應三欄 | OIDC 身分提供者設定（多實例並存）；`client_secret_enc` 登記於 `envelopeMigrationTargets` |
| UserExternalIdentity | `user_external_identities` | baseline（`idx_user_external_identities_domain` partial unique） | 使用者的外部身分關聯，鍵為 `(issuer, client_id, subject)` |
| OIDCFlowState | `oidc_flow_states` | baseline（`expires_at` 索引） | OIDC 登入流程的伺服端狀態（state/nonce/PKCE/瀏覽器綁定，一次性消費） |
| OIDCLoginTicket | `oidc_login_tickets` | baseline（`expires_at` 索引） | callback → SPA 的一次性交棒憑證（僅存雜湊） |
| LDAPDirectory | `ldap_directories` | baseline（CHECK `singleton = 1` ＋ `idx_ldap_directories_singleton` partial unique）＋增量 `20260908_group_role_mapping` 加 `attr_group` 欄 | LDAP 目錄設定（設定面自 env 遷入 DB）；`bind_password_enc` 登記於 `envelopeMigrationTargets` |
| GroupRoleMapping | `group_role_mappings` | **增量 `20260908_group_role_mapping`（非 baseline）**（CHECK `chk_group_role_mapping_source`＝來源恰一；`idx_group_role_mappings_ldap`／`idx_group_role_mappings_oidc` 兩條 partial unique） | 外部群組對角色的映射規則（管理者維護；規則掛在目錄 XOR 身分提供者上） |
| UserRoleMapping | `user_role_mappings` | **增量 `20260908_group_role_mapping`（非 baseline）**（複合主鍵 `(user_id, role_id, channel)`，除主鍵外不另建索引） | 某條登入途徑於最近一次重算後認定的映射事實（每次登入重算，通道進主鍵故兩條途徑各自成列） |
| ExternalGroup | `external_groups` | 增量 `20260930_identity_group_mappings` | 來源內共用外部群組字典及選填備註 |
| GroupUserGroupMapping | `group_user_group_mappings` | 增量 `20260930_identity_group_mappings` | 外部群組對使用者群組的規則 |
| UserRoleMappingRuleSupport | `user_role_mapping_rule_supports` | 增量 `20260930_identity_group_mappings` | 角色逐規則支持 |
| UserGroupMappingRuleSupport | `user_group_mapping_rule_supports` | 增量 `20260930_identity_group_mappings` | 使用者群組逐規則支持 |
| SchemaMigration | `schema_migrations` | **`RunMigrations` 的 bootstrap DDL**（見下） | migration 版本追蹤（框架內部） |

應用資料表共 **96 張**（46 張 baseline 建的表，扣掉關聯表 `user_roles`／`user_group_members`＝44，
再加 **52 張由 baseline 之後的增量 migration 建的表**，依各增量檔的 `CREATE TABLE` 計：`audit_export_jobs`、`offsite_profiles`、
`offsite_objects`、`user_source_ips`、`rotation_report_schedules`、`change_secret_batches`，
憑證庫四表 `credentials`／`credential_secret_versions`／`credential_rotations`／`credential_rotation_members`，
`credential_job_authorizations`，`credential_impact_confirmations`，
群組映射六表 `group_role_mappings`／`user_role_mappings`／`external_groups`／`group_user_group_mappings`／`user_role_mapping_rule_supports`／`user_group_mapping_rule_supports`，
政策組四表 `policy_groups`／`policy_clauses`／`policy_clause_controls`／`policy_clause_annotations`，
`kek_topologies`，`agent_tokens`，`access_request_items`，
agent 稽核四表 `agent_tool_calls`／`agent_task_reports`／`agent_probe_events`／`agent_visibility_exposures`，
權限模型三表 `user_group_roles`／`role_binding_nodes`／`authz_state`，
`permission_state_events`、`role_permissions`，`security_policy_history`、`security_policy_floor_raises`，
系統安全告警三表 `system_alert_outbox`／`system_alert_details`／`system_alert_severity_overrides`，
`user_channel_observations`，`asset_host_key_mismatches`，`credential_host_identity_confirmations`，`user_release_guidance`，主機帳號盤點兩表 `host_account_scans`／`host_account_findings`，堡壘機專用帳號測試登入結果 `executor_login_checks`，鍵盤紀錄中繼資料 `keystroke_records`，個人 API 憑證兩表 `api_tokens`／`api_token_roles`，通知內容 `notification_messages`，passkey 兩表 `webauthn_credentials`／`webauthn_challenges`，與專用帳號主機動作三表 `executor_host_provisions`／`executor_host_jobs`／`executor_host_job_items`）；
連同兩張關聯表與 `schema_migrations`，全新安裝的資料庫共 **102 張**表
（守衛基準見 `baseline_pg_test.go` 的 `TestBaselineOnEmptySchemaPostgres`）。
baseline 的 DDL 總數為 **188 條**（46 建表 ＋ 26 外鍵 ＋ 116 索引），
另有 **162 條索引**（116 條顯式 `CREATE INDEX` ＋ 46 條主鍵）與 **13 條 CHECK**——**上述三個數字皆只計 baseline，
不含七十四條增量 migration**。各條增量各自新增的表、索引、欄位與 CHECK 逐條見「Migration 版本一覽」，
全新安裝的最終形狀以守衛基準為準。

**`schema_migrations` 是唯一不由 baseline 建立的表**，也是產品程式碼中唯一的 `IF NOT EXISTS`：
它有雞生蛋問題——必須先於「讀取已套用版本集合」而存在，故不能由 baseline 建立
（baseline 該不該執行，正是靠讀它來判定）。其欄位形狀為 `varchar(50) NOT NULL` / `timestamptz NOT NULL` / PK on version。
DDL 見 `backend/internal/database/migrations.go` 的 `schemaMigrationsBootstrapDDL`。

**開機不跑 `AutoMigrate`**。啟動順序
（`backend/cmd/server/stage1.go`）：`InitDatabase()` → `RunMigrations()` → `SeedDatabase()`。
`RunMigrations` 只做四件事：建 `schema_migrations` → 讀已套用集合 → **fail-close 判定**（見下）
→ 套用未執行的 migration（現況共七十五條：baseline 加七十四條增量，清單見「Migration 版本一覽」）。

守衛：
- `backend/cmd/server/schema_source_guard_test.go` 的 `TestNoAutoMigrateInProductionCode`
  ——AST 掃描產品程式碼，**零 `AutoMigrate`、無例外清單**。
- `backend/internal/database/schema_parity_test.go`（第 1 層，離線、不需資料庫、不可被 skip）
  ——`schemaParityModels` 的 **49 個 model** 與 schema DDL 逐欄位名雙向比對；比對的 DDL 來源
  自 `20260824_audit_export_jobs` 起擴為 **baseline ＋ 全部增量**（`schemaDDLStatements()`），
  故增量建的 `audit_export_jobs` 同受此守衛，不因不在 baseline 而脫離 parity 檢查。
- `backend/internal/database/baseline_parity_pg_test.go`、`index_declaration_parity_test.go`
  （第 2 層，PG-gated）——型別／可空／預設／索引／約束層級的 parity，以及具名結構不變式的
  `pg_get_indexdef` 逐字比對。

**fail-close（既有資料庫拒絕啟動）**：`schema_migrations` 內若出現本版程式碼不認識的版本、
且 baseline 尚未套用，`RunMigrations` 會**在任何寫入之前**拒絕啟動
（判定在 `migrations.go` 的 `RunMigrations`，錯誤文案在同檔的 `legacySchemaError`）。
判定會先扣掉 `runtimeMarkerVersions`——那些是模組借用本表做的執行期冪等標記，不是 migration
（現況四個成員：LDAP env seed 的 `20260804_ldap_env_seeded`、離機儲存 env seed 的
`20260825_offsite_env_seeded`、憑證密文轉換的 `20260906_credential_secrets_converted`、
審核範圍管理鍵補鍵的 `20261030_approver_scope_management_key`）。
**本版不提供既有資料庫的就地升級路徑**；維運面的處置見
[docs/ops/upgrade-sop.md](./ops/upgrade-sop.md)。

---

## ER 關係圖

```mermaid
erDiagram
    users ||--o{ user_roles : has
    roles ||--o{ user_roles : has
    user_groups ||--o{ user_group_roles : assigned
    roles ||--o{ user_group_roles : assigned
    users ||--o{ user_group_members : member_of
    user_groups ||--o{ user_group_members : has
    user_groups ||--o{ asset_authorizations : granted_to
    users ||--o{ sessions : creates
    users ||--o{ asset_authorizations : granted_to
    users ||--o{ audit_logs : performs
    users ||--o{ snippets : owns
    users ||--o{ refresh_tokens : issues
    users ||--o{ password_histories : keeps
    users ||--o{ access_reviews : signs_off
    sessions ||--o{ session_commands : captures
    sessions ||--o{ command_alerts : triggers
    sessions ||--o{ clipboard_events : captures
    alert_rules ||--o{ command_alerts : matched_by

    assets ||--o{ sessions : connects
    assets ||--o{ asset_accounts : owns
    credentials ||--o{ asset_accounts : bound_to
    credentials ||--o{ credential_secret_versions : versions
    credentials ||--o{ credential_rotations : rotates
    credential_rotations ||--o{ credential_rotation_members : targets
    asset_accounts ||--o{ credential_rotation_members : member_of
    assets ||--o{ asset_nodes : mounted
    asset_groups ||--o{ asset_nodes : contains
    asset_groups |o--o{ asset_groups : parent_of
    assets ||--o{ asset_authorizations : authorized
    assets ||--o| asset_host_keys : pinned
    assets ||--o{ change_secret_records : rotated

    asset_groups ||--o{ asset_authorizations : authorized
    change_secret_plans ||--o{ change_secret_records : executes
    change_secret_batches ||--o{ change_secret_records : executes

    users ||--o{ access_requests : requests
    assets ||--o{ access_requests : first_item_mirror
    access_requests ||--|{ access_request_items : contains
    assets ||--o{ access_request_items : requested
    users |o--o{ access_requests : executes
    access_request_items |o--o| asset_authorizations : issues_ticket
    access_requests |o--o| asset_authorizations : issues_ticket
    users ||--o{ approver_scopes : reviews
    assets ||--o{ approver_scopes : scoped
    asset_groups ||--o{ approver_scopes : scoped

    users ||--o{ user_external_identities : linked_to
    oidc_providers ||--o{ user_external_identities : configures

    users ||--o{ user_source_ips : seen_from

    policy_groups ||--o{ policy_clauses : contains
    policy_clauses ||--o{ policy_clause_controls : requires
    policy_clauses |o--o| policy_clause_annotations : annotated

    users {
        uint id PK
        string username UK
        string email UK_nullable
        string password
        string full_name
        string local_display_name
        bool active
        bool is_ldap
        string provisioning_origin
        bool external_credential
        int credential_epoch
        string totp_secret_enc
        bool totp_enabled
        time passkey_admin_alerted_at
        uint64 totp_last_step
        int failed_login_attempts
        time locked_until
        bool must_change_password
        time password_changed_at
        time last_login_at
        bool inactivity_exempt
        string allowed_cidrs
    }

    user_source_ips {
        uint user_id PK
        string client_ip PK
        time first_seen_at
        time last_seen_at
        time first_session_at
        uint first_session_id
    }

    roles {
        uint id PK
        string name UK
        string description
    }

    assets {
        uint id PK
        string name
        string protocol
        string host
        int port
        string username
        string password_enc
        uint created_by FK
        string access_policy
        string db_name
        string db_tls_mode
        string allowed_databases
        string k8s_namespace
    }

    asset_accounts {
        uint id PK
        uint asset_id FK
        uint credential_id FK
        uint effective_version_id FK
        string username
        bool is_default
        bool privileged
        string auth_method
        string note
        string purpose
    }

    credentials {
        uint id PK
        string name UK
        string scope
        string username
        string secret_type
        string auth_method
        string protocol_family
        uint current_version_id FK
        uint pending_version_id FK
        uint active_rotation_id FK
        int rotation_epoch
        string owner_kind
        uint owner_node_id
    }

    credential_impact_confirmations {
        string id PK
        uint credential_id
        uint user_id
        string operation
        int authz_version
        string out_of_scope_asset_ids
    }

    credential_secret_versions {
        uint id PK
        uint credential_id FK
        int version_no
        string secret_type
        string password_enc
        string private_key_enc
        string public_key
        string created_reason
    }

    credential_rotations {
        uint id PK
        uint credential_id FK
        int epoch
        string mode
        uint target_version_id FK
        string status
        uint requested_by FK
    }

    credential_rotation_members {
        uint id PK
        uint rotation_id FK
        uint account_id FK
        uint credential_id FK
        uint asset_id FK
        uint from_version_id FK
        uint target_version_id FK
        string state
        int attempt_count
        string last_error
    }

    asset_groups {
        uint id PK
        string name
        string description
        uint parent_id FK
    }

    asset_nodes {
        uint id PK
        uint asset_id FK
        uint node_id FK
    }

    sessions {
        uint id PK
        string session_id UK
        string status
        string protocol
        uint user_id FK
        uint asset_id FK
        string end_reason
        string recording_path
        uint account_id
        string account_username
        uint auth_provider_id
        int auth_epoch
        string k8s_pod
        string k8s_pod_uid
        bool db_console
    }

    asset_authorizations {
        uint id PK
        uint user_id FK
        uint user_group_id FK
        uint asset_id FK
        uint asset_group_id FK
        string permission
        time date_start
        time date_expired
        string source
        string accounts
        uint granted_by FK
        string restore_generation
    }

    user_groups {
        uint id PK
        string name UK
        string description
    }

    access_requests {
        uint executor_user_id FK
        time closed_at
        uint id PK
        uint requester_id FK
        uint asset_id FK
        string reason
        string status
        uint approver_id FK
        uint authorization_id FK
        time pending_expires_at
    }

    approver_scopes {
        uint id PK
        uint approver_id FK
        uint asset_id FK
        uint asset_group_id FK
        uint subject_user_id FK
        uint subject_group_id FK
        uint granted_by FK
    }

    access_request_approvals {
        uint item_id FK
        uint id PK
        uint request_id FK
        uint approver_id FK
        string note
    }

    audit_logs {
        uint id PK
        string action
        string resource
        uint resource_id
        string status
        uint user_id FK
        string username
        string idempotency_uuid UK
    }

    session_commands {
        uint id PK
        uint session_id FK
        uint user_id FK
        uint asset_id FK
        string command
        int seq
        time executed_at
        string k8s_pod
        bool degraded
        string degrade_reason
        string event_id
        string target_database
        string result_status
        string tx_state_after
    }

    alert_rules {
        uint id PK
        string name
        string pattern
        string severity
        string action
        string protocols
        bool enabled
    }

    command_alerts {
        uint id PK
        uint rule_id FK
        string rule_name
        string kind
        string reason_code
        uint session_id FK
        uint user_id FK
        uint asset_id FK
        string command
        string severity
        time triggered_at
        uint reviewed_by
        time reviewed_at
        string disposition
        string note
    }

    notification_channels {
        uint id PK
        string name
        string type
        string url
        string secret
        bool enabled
        string language
        string min_severity
        string target
        time destination_changed_at
        int destination_version
        time abandon_notified_at
        bool direct_message_enabled
        time dm_issue_notified_at
    }

    clipboard_events {
        uint id PK
        uint session_id FK
        string direction
        string content_enc
        int content_length
        string content_status
    }

    asset_host_keys {
        uint id PK
        uint asset_id UK
        string algorithm
        string fingerprint
        string public_key
        string host
        int port
        bool reset_pending
    }

    snippets {
        uint id PK
        uint user_id FK
        string name
        string content
    }

    change_secret_plans {
        uint id PK
        string name UK
        string asset_ids
        string target_kind
        uint target_credential_id FK
        string cron
        bool enabled
    }

    change_secret_records {
        uint id PK
        uint plan_id FK
        uint batch_id FK
        uint asset_id FK
        uint credential_id FK
        uint target_version_id FK
        string status
        string error
        time executed_at
    }

    change_secret_batches {
        uint id PK
        string username
        string password_mode
        int target_count
        string status
        time started_at
        time finished_at
    }

    refresh_tokens {
        uint id PK
        uint user_id FK
        string token_hash UK
        time session_started_at
        time expires_at
        time last_used_at
        string auth_method
        uint provider_id
        int auth_epoch
        int cred_epoch
        string restore_generation
        time revoked_at
        string revoked_reason
    }

    oidc_providers {
        uint id PK
        string name
        string issuer UK
        string client_id UK
        string client_secret_enc
        string scopes
        string admission_mode
        string admission_rules
        bool force_shared
        int auth_epoch
        bool enabled
    }

    user_external_identities {
        uint id PK
        uint user_id FK
        uint provider_id FK
        string issuer UK
        string client_id UK
        string subject UK
        string claim_username
        string claim_email
        time last_login_at
    }

    ldap_directories {
        uint id PK
        int singleton UK
        string name
        string url
        string bind_dn
        string bind_password_enc
        string base_dn
        string user_filter
        string attr_email
        string attr_fullname
        bool skip_tls_verify
        bool enabled
    }

    security_policies {
        string key PK
        string value
        string updated_by
        time updated_at
    }

    password_histories {
        uint id PK
        uint user_id FK
        string password_hash
        time created_at
    }

    access_reviews {
        uint id PK
        uint reviewed_by FK
        string reviewer_name
        time reviewed_at
        string scope
        string note
        int authorization_count
        string matrix_snapshot
    }
```

> 政策組四表之間**沒有任何外鍵**：條文與要求以組代號掛靠政策組，備註以（組代號，條號）
> 掛靠條文。圖上的三條關係是資料語義而非資料庫約束。刪除自建組時連帶清除其條文、要求與
> 備註，這件事由寫入端的單一交易完成並有測試釘住——交給資料庫的 `ON DELETE CASCADE`
> 會讓「刪了什麼」不出現在任何一段可讀的程式碼裡，而那正是稽核要問的事。備註表**刻意**
> 不指向條文列：條文會因升級而被標記移除，備註必須在那之後仍然存在且可讀。
> 要求的 `policy_key` 指向的是安全設定鍵的**定義**（在程式碼裡），不是 `security_policies`
> 的資料列——該鍵沒有政策列時以出廠預設參與判定，故兩張表之間不存在關係。

---

## 模型詳細定義

### 1. User（用戶）

**表名**: `users`
**檔案**: `backend/internal/model/user.go`
**建表方式**: baseline（`baseline_schema_identity.go`）＋增量 migration `20260826_source_ip_forensics`
（`ALTER TABLE users ADD COLUMN allowed_cidrs text NOT NULL DEFAULT ''`，見下欄位表末列與「Migration 版本一覽」）
＋增量 migration `20260908_group_role_mapping`（群組觀測快照三欄，皆可空）
＋`20260921_identity_agent_principal`（kind、owner_user_id、breaker_pending_at）。
兩條 partial unique index 承載帳號名的資料層不變式：
`idx_users_username`＝`(username) WHERE deleted_at IS NULL`、`idx_users_email`＝`(email) WHERE email IS NOT NULL AND deleted_at IS NULL`
——謂詞 GORM tag 表達不了，只能由顯式 DDL 承載

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `Username` | string | `uniqueIndex;not null;size:50` | `username` | 登入帳號 |
| `Kind` | string | `size:16;not null;default:human` | `kind` | CHECK 僅 human／agent；建立後不可變 |
| `OwnerUserID` | *uint | - | `owner_user_id` | FK users(id)；表級 CHECK：agent 必填、human 必須 NULL；服務驗證 owner 為啟用中的 human |
| `BreakerPendingAt` | *time.Time | - | `breaker_pending_at` | 非空阻止發證；本 change 不提供寫入／清除入口 |
| `Email` | string | `uniqueIndex;size:100` | `email` | 電子郵件 |
| `Password` | string | `not null` | `-` | bcrypt 雜湊密碼 |
| `FullName` | string | `size:100` | `full_name` | 顯示名稱 |
| `Active` | bool | `default:true` | `active` | 啟用狀態 |
| `IsLDAP` | bool | `default:false` | `is_ldap` | 是否 LDAP 用戶 |
| `ProvisioningOrigin` | string | `size:16;not null;default:'local'` | `provisioning_origin` | 供應來源（`local`／`ldap`／`oidc`）：建立時寫入後不可變，僅供顯示、稽核與統計，**不參與授權判定**。 |
| `ExternalCredential` | bool | `default:false` | `external_credential` | 憑證由外部提供者管理，禁止一切本地密碼路徑。語義刻意是「外部化＝true」而非「有本地密碼＝true」——GORM 對帶 `default` tag 的欄位遇零值交由 DB 填 default，`default:true` 的 bool 顯式寫 false 會被覆寫（真 postgres 實測），反轉後外部帳號寫非零值故必寫入。同 migration |
| `CredentialEpoch` | int | `not null;default:0` | `-` | **使用者級**憑證世代（單調遞增）。解除外部身分綁定／帳號停用刪除／改為僅外部登入／改密時推進，使該使用者既有憑證全數失效；**自動鎖定刻意不推進**（鎖定可由未認證第三方觸發，推進將使其成為遠端斷線武器）。換發路徑一律簽發當下現查，不得繼承來源憑證。同 migration |
| `TOTPSecretEnc` | string | `size:512` | `-` | TOTP secret（AES 加密，永不輸出 JSON）。migration `v7.7` 補欄 |
| `TOTPEnabled` | bool | `default:false` | `totp_enabled` | 是否啟用 MFA/TOTP |
| `TOTPLastStep` | *uint64 | - | `-` | 最後成功消耗的 TOTP time-step 索引（⌊unix/30⌋）；驗證僅接受 step > 此值並以 CAS 原子推進，防同碼重放（PCI 8.5.1）。 |
| `FailedLoginAttempts` | int | `default:0` | `-` | 連續登入失敗計數（密碼與 TOTP 失敗共用）；達 `lockout_max_attempts` 觸發鎖定（PCI 8.3.4）。 |
| `LockedUntil` | *time.Time | - | `locked_until,omitempty` | 鎖定到期時間；到期放行時計數一併歸零。 |
| `MustChangePassword` | bool | `default:false` | `must_change_password` | 強制改密旗標；seed admin 預設 true，admin 重設後依政策 `force_change_on_reset` 設 true（PCI 8.3.5/2.2.2）。 |
| `PasswordChangedAt` | *time.Time | - | `password_changed_at,omitempty` | 最後改密時間。 |
| `LastLoginAt` | *time.Time | - | `last_login_at,omitempty` | 最後成功登入時間；閒置停用判定（8.2.6）據此。 |
| `InactivityExempt` | bool | `default:false` | `inactivity_exempt` | 閒置帳號自動停用豁免（per-user 永久旗標）；seed admin 預設豁免，避免唯一管理員久未登入被自動停用鎖死（PCI 8.2.6）。 |
| `AllowedCIDRs` | string | `column:allowed_cidrs;type:text;not null;default:''` | `-`（不出 JSON） | **允許來源網段清單的儲存形式**：逗號分隔、已正規化的前綴字串（沿 `alert_rules.protocols` 的逗號分隔慣例；前綴本身不含逗號，不需結構化格式）。**空字串＝不限制來源**。只由 service 層經 `internal/sourceip` 單一實作驗證後寫入。欄名以 `column:` 顯式釘死——GORM 的 snake_case 會把 `CIDRs` 拆成 `c_id_rs`。DB 側為 `text NOT NULL DEFAULT ''`，由增量 migration `20260826_source_ip_forensics` 加欄 |
| `AllowedCIDRList` | []string | `-`（非持久化） | `allowed_cidrs` | 清單的 API 形狀（字串陣列），由 service 層自 `AllowedCIDRs` 拆出。**衍生欄、不入庫**；未經 service 裝飾的 `User` 值此欄為 nil（序列化為 `null`） |
| `AllowedCIDRsStatus` | string | `-`（非持久化） | `allowed_cidrs_status,omitempty` | 有效涵蓋狀態：`unrestricted`（清單空）／`effectively_unrestricted`（清單非空但含全域前綴，實際等於不限）／`restricted`。由伺服端單一實作依**實際放行的範圍**計算，介面不自行推算。**衍生欄、不入庫** |
| `AllowedCIDRFamilies` | []string | `-`（非持久化） | `allowed_cidrs_families,omitempty` | 狀態為 `effectively_unrestricted` 時被全放行的位址家族（`v4`／`v6`），供介面指出「含全域前綴的是哪一族」。**衍生欄、不入庫**。注意判定端點 `POST /api/v1/users/source-policy/check` 的回應把同一份資料放在 `families` 鍵（非 `allowed_cidrs_families`），兩處不同名，見 [API_SPEC.md](API_SPEC.md) |
| `GroupSnapshotChannel` | string | `size:64` | `group_snapshot_channel,omitempty` | 群組觀測快照：最近一次成功讀到群組的登入途徑，形如 `directory:1`／`provider:3`。由增量 `20260908_group_role_mapping` 加欄 |
| `GroupSnapshotGroups` | string | `type:text` | `group_snapshot_groups,omitempty` | 群組觀測快照：當次觀測到的群組原始值（JSON 陣列，**不做任何正規化**；空集合存 `[]`）。同 migration |
| `GroupSnapshotAt` | *time.Time | - | `group_snapshot_at,omitempty` | 群組觀測快照：觀測時間。同 migration |
| `PasskeyAdminAlertedAt` | *time.Time | - | `-`（不出現在回應） | 「只有 passkey 的管理者」系統告警的去重標記（`passkey_admin_alerted_at`，可空）：帳號處於「有效權限含帳號管理、有 passkey、未啟用驗證器 App」而週期性檢查發出告警時，與告警同一筆交易寫入（條件式更新只對空值成立，同一次進入只發一則）；檢查看到帳號已離開該狀態時清空，之後再次進入會再發。只由該檢查以單欄更新寫入。由增量 `20261201_passkey_admin_alert_mark` 加欄 |

**群組觀測快照三欄的紀律**：三欄**只供診斷**（回答「上一次登入時，這個來源說這個人在哪些群組」），
**不作為任何授權判定的依據**——授權讀的是角色指派關聯表與映射事實表。寫入點單一
（`modules/identity/role_mapping_recompute.go` 的 `storeGroupObservationSnapshot`，在重算的同一交易內），
且**只在群組已知時寫**：讀不到群組時覆蓋，會抹掉「上次成功讀到什麼」這個唯一的診斷線索。
值是外部來源自報的，介面呈現時標示為外部自報、不與本系統自有的識別值混排。

**認證來源常數**（登入稽核標註用，同時作為 `users.provisioning_origin` 的值域）:
```go
const (
    AuthSourceLocal = "local" // 本地帳密認證
    AuthSourceLDAP  = "ldap"  // LDAP 目錄認證
    AuthSourceOIDC = "oidc" // OIDC 身分提供者認證
)
```

**身分三分與 `IsExternal()`**：單一欄位無法同時承擔「帳號怎麼來的」、
「能不能用本地密碼」、「本次怎麼登入的」三種判定——admin 把外部身分綁到既有本地帳號後即自相矛盾。
故拆為：供應來源（`provisioning_origin`，不可變）、憑證外部化（`external_credential`）、
本次登入方式（執行期值，隨流程傳遞**不落庫**）。
`model.User.IsExternal()` 取三訊號（`external_credential`／`is_ldap`／`provisioning_origin != local`）的**聯集**
（fail-secure：單欄漂移不會打開本地密碼路徑）；所有密碼類判定（自助改密、admin 重設、
本地登入分派、封存解封的初始管理員驗證）一律經此方法，不得直讀單一欄位。
過渡期不變式：`(is_ldap=true) ⟺ (provisioning_origin='ldap')`、`origin != local ⟹ external_credential`。

**索引（實際 DB 狀態）**:
- migration `v7.6` 將 `username`/`email` 唯一索引改為 **partial unique index**（`WHERE deleted_at IS NULL`），
  避免軟刪除列永久佔用帳號名稱。model tag 仍為一般 `uniqueIndex`，實際約束以 migration 為準。
- `email` 唯一索引為 partial：`WHERE email IS NOT NULL AND deleted_at IS NULL`
  （僅約束非 NULL 值）。`email` 欄改以 **NULL 表達「未知」**（非空字串，model 型別 `*string`），
  既有 `''` 一次性正規化為 NULL；多個無 email 帳號（如 LDAP 衝突影子帳號）可並存。
- `allowed_cidrs` **無索引**：判定一律以主鍵讀單列（每個判定點現讀該欄、不快取、不進 JWT），
  沒有以清單內容為條件的查詢。唯一會掃該欄全表的是失效恢復謂詞
  （`identity/source_policy_gate.go` 的 `EvaluateSourcePolicyHealth`），
  呼叫時機限於啟動、清單成功寫入後、以及判定點成功讀取且目前失效中時。

**欄位備註**:
- `local_display_name`（nullable，`*string`，無唯一約束）：使用者自助顯示名。
  初始 NULL、不由 username/full_name/IdP 初始化、trim 後空字串寫回 NULL。顯示名 resolver
  `local_display_name || full_name || username`（`model.User.DisplayName()`）；僅裝飾/自我檢視場景使用，
  身分敏感場景一律 `username`（安全紅線）。

**關聯**:
- `Roles []Role` - 多對多（透過 `user_roles` 表）
- `Groups []UserGroup` - 多對多（透過 `user_group_members` 表，授權主體分組）

---

### 1b. AgentToken（agent 長效憑證）

**表名**：`agent_tokens`；**來源**：增量 `20260921_identity_agent_principal`；**模型**：`model/agent_token.go`。
無軟刪除，撤銷與停用保留原列；只存 SHA-256，不存可還原秘密。明文僅在建立回應交付一次。

| DB 欄位 | 型別／約束 | JSON／語義 |
|---|---|---|
| `id` | bigserial PRIMARY KEY | `id` |
| `user_id` | bigint NOT NULL，FK users(id)，索引 idx_agent_tokens_user_id | `user_id`，agent 主體 |
| `name` | varchar(100) NOT NULL | `name` |
| `token_hash` | varchar(64) NOT NULL，唯一索引 idx_agent_tokens_token_hash | 不輸出 JSON；完整明文的 SHA-256 hex |
| `created_by` | bigint NOT NULL，FK users(id) | `created_by` |
| `created_at` | timestamptz | `created_at` |
| `expires_at` | timestamptz NOT NULL | `expires_at`；必填非指標，建立時須在未來 |
| `last_used_at` | timestamptz NULL | `last_used_at`；節流更新，寫入失敗不影響認證 |
| `revoked_at` | timestamptz NULL | `revoked_at` |
| `revoked_by` | bigint NULL，FK users(id) | `revoked_by` |
| `revoke_note` | text | `revoke_note` |
| `suspended_at` | timestamptz NULL | `suspended_at` |
| `suspended_reason` | text | `suspended_reason` |
| `restore_generation` | varchar(64) NOT NULL DEFAULT `''` | 不輸出 JSON；簽發當下的還原世代（第 65 節），空字串＝簽發於從未還原過的世代。驗證時與目前世代不同即拒絕，與撤銷、停用走同一個無效出口；不改列、不刪列。由增量 `20261017_permission_state_attestation` 加欄，存量列為空字串 |

owner 憑證世代進位時，同交易停用名下 token；不保存 token 的 owner 世代快照。
重新啟用 owner 不恢復舊 token。兩種失效狀態皆冪等，狀態寫入與相關稽核同交易。

### 2. Role（角色）

**表名**: `roles`
**檔案**: `backend/internal/model/role.go`
**建表方式**: baseline（`baseline_schema_identity.go`），含 `idx_roles_name` 唯一索引
（**非** partial：本表雖有 `deleted_at`，軟刪除的角色名仍佔用該名稱）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `Name` | string | `uniqueIndex;not null;size:50` | `name` | 角色名稱 |
| `Description` | string | `size:200` | `description` | 角色描述 |
| `DefinitionVersion` | int64 | `not null;default:0` | `-` | 定義版本，由增量 `20261017_role_definitions` 加欄。`0` 為升級前存量的相容角色目錄（`GET /roles` 只列這個目錄；各指派寫入口另接受範本與自訂角色）；範本與服務建立的自訂角色一律 `>= 1`，每次修改或刪除加一 |
| `TemplateRoleID` | *uint | - | `-` | 自訂角色的起手來源角色 ID，僅作說明；來源被刪除時清空，不影響已複製的集合 |
| `BuiltinKey` | *string | `size:32` | `-`（不出現在 API 回應） | 內建範本識別，由增量 `20261016_authz_permission_model` 加欄。非空者為鎖定的內建範本：`super_admin`（名稱 `admin`）／`auditor`／`user`／`approver`；NULL 為非內建角色。部分唯一索引 `uq_roles_builtin_key`（`WHERE builtin_key IS NOT NULL`）保證每個識別至多一列，CHECK `roles_builtin_key_check` 限定值域（`20261017_role_definitions` 起另含 `identity_admin`／`security_admin` 兩個鎖定的管理範本，`20261101_scoped_template_builtin_keys` 起再含 `asset_admin`／`authz_admin` 兩個可限定節點的鎖定範本） |

**範圍化管理範本的種入**: 內建角色清單現為八個識別：`super_admin`（名稱 `admin`）、`auditor`、`user`、`approver`、`identity_admin`、`security_admin`、`asset_admin`、`authz_admin`。後兩者的儲存名稱與識別同值（`asset_admin`、`authz_admin`），`definition_version` 為 `1`，權限集合在程式中、不寫 `role_permissions`，顯示名稱由前端語系檔提供；角色說明保存在角色列，列表依 API 回傳值顯示。`20261101_scoped_template_builtin_keys` 只重建 CHECK，不寫任何角色列；兩列由服務啟動時的資料步驟在權限附證來源注入之後、對外服務之前種入：單一交易內依序開始權限變更、寫兩列、推進權限版本，附證已啟用時同交易留下一筆可重放事件，未啟用則不寫事件。種入不建任何指派，升級後沒有人持有這兩個角色。重入時兩列已存在且內容相同則零寫入；預定名稱或識別已被其他角色占用、或同識別的列內容不同時，整筆不套用、不改寫該列，啟動日誌以固定前綴 `[ScopedTemplateSeed]` 列出衝突（`conflicts` 與 `conflict_detail`），服務照常啟動。僅當原因是可編輯的自訂角色占用名稱時，改名後下一次啟動補做；內建識別衝突、已軟刪的列、定義版本或權限列不同者，改名無法排除，該列維持原狀，須先在資料庫修正。

**預設角色常數**:
```go
const (
    RoleAdmin    = "admin"    // 管理員
    RoleUser     = "user"     // 一般用戶
    RoleAuditor  = "auditor"  // 稽核人員
    RoleApprover = "approver" // 審核人（可疊加角色；seed 補種）
)
```
`approver` 為可疊加角色：不進 JWT 的三階 `primaryRoleOf` 判定（admin>auditor>user 不變），
審核端點以 DB roles 即時判定（撤角色即時生效）；審核範圍見 ApproverScope。

**關聯**:
- `Users []User` - 多對多（透過 `user_roles` 表）

---

### 2b. user_roles（用戶×角色關聯表）

**表名**: `user_roles`
**檔案**: `backend/internal/model/user_role.go`（`model.UserRole`）。關聯讀取仍走
`model.User.Roles` 與 `model.Role.Users` 的 `gorm:"many2many:user_roles;"` tag（`user.go`、`role.go`）
——本結構是這張表的形狀宣告，**不是**以 `SetupJoinTable` 掛上去的自訂關聯結構，故預載入路徑
只讀角色本體、忽略額外欄（由 `internal/database/user_role_join_model_test.go` 的
`TestUserRoleJoinModelPreloadIgnoresExtraColumns` 釘住）
**建表方式**: baseline（`baseline_schema_identity.go`）建 `(role_id, user_id)` 複合主鍵與
兩條外鍵 `fk_user_roles_role`→`roles(id)`、`fk_user_roles_user`→`users(id)`；
＋增量 `20260908_group_role_mapping` 加 `source` 欄＋增量 `20261016_authz_permission_model` 加 `scope_kind` 欄與 CHECK。無其他索引

**維護紀律（本表曾經沒有守衛，現在有了）**: 加上 `source` 欄之前，本表沒有 model 結構，
故不在 `schemaParityModels` 的射程內——改 model 既不會動到本表、也不會有任何測試變紅。
`model.UserRole` 出現之後這一點已反轉：本表**已列入 `schemaParityModels`**
（`internal/database/database.go`），`schema_parity_test.go`（第 1 層，欄位名雙向比對）
會檢查它。故現在改本表的形狀是**兩處同步**：`model.UserRole` 加欄，並在 DDL（baseline
或新的增量 migration）加對應語句；只改一邊，第 1 層 parity 守衛就會紅。
**姊妹表 `user_group_members` 仍無 model 結構，其陷阱仍成立**（見 29b）。

| 欄位（DDL） | 類型 | 說明 |
|------------------|------|------|
| `role_id` | bigint NOT NULL | 角色；複合主鍵之一 |
| `user_id` | bigint NOT NULL | 使用者；複合主鍵之一 |
| `scope_kind` | varchar(8) NOT NULL DEFAULT `'global'` | 這一列指派的範圍種類：`global`（全域）／`nodes`（一組節點，節點列在 `role_binding_nodes`）。CHECK `user_roles_scope_kind_check`；model 欄位 `json:"-"`，不出現在 API 回應。存量列一律落在 `global`。由增量 `20261016_authz_permission_model` 加欄 |
| `source` | varchar(16) NOT NULL DEFAULT `'manual'` | 這一列的來源三態：`manual`（只由管理者指派）／`mapped`（只由外部群組映射賦予）／`both`（兩者並存）。由增量 `20260908_group_role_mapping` 加欄 |

無 `created_at`／`deleted_at`：關聯為硬刪（增刪列即掛/摘）。

**`source` 是投影，不是事實源**：它由「這一列有沒有管理者指派的成分」與「映射事實表
`user_role_mappings` 有沒有對應的列」推導，於同一交易內更新；兩者不一致時以映射事實表為準。
存在的理由是讓本地管理員計數與列表查詢不必每次去 join 映射事實表。

- **三態而不是兩態**：兩態下「把一個由外部群組賦予的角色固定下來」只能靠刪列或加列表達，
  而刪列等於有效角色集縮減、縮減會推進憑證世代把人踢下線，下一次登入重算又把列長回來。
  三態下固定與解除固定都是單條更新，不動有效角色集。
- **本地管理員計數只認管理者指派的成分**（`model.IsManualSource`＝`manual` 或 `both`）：
  只由映射賦予的管理員角色會隨群組異動在下一次登入消失，撐不住封存解封的能力。
- **存量列與既有的角色寫入路徑一律落在 `manual`**：那些路徑寫的都是兩欄 INSERT、吃欄位預設。
  語義是「認證通過即基本存取，外部群組只管升權」，基本角色永不受映射控制。
- **寫入面收口**：`UPDATE`／`INSERT INTO`／`DELETE FROM user_roles` 的 SQL 只准出現在
  `backend/internal/model/user_role_write.go`，GORM 的 `Association("Roles")` 增刪介面
  在產品程式碼全樹禁用（測試檔不在守衛射程）；
  由 `internal/modules/identity/role_write_guard_test.go` 的 `TestRoleAuditWriteSitesGuard`
  雙向釘住（未登記的呼叫點紅、登記的呼叫點消失也紅）。新增一條角色寫入路徑就要一併登記。

---

### 3. Asset（資產）

**表名**: `assets`
**檔案**: `backend/internal/model/asset.go`
**建表方式**: baseline（`baseline_schema_asset.go`），含 `idx_assets_name`＝`UNIQUE (name) WHERE deleted_at IS NULL`
（partial unique，軟刪列不佔名；model tag 僅為一般 `index`，實際約束以 baseline 為準）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `Name` | string | `not null;size:100;index` | `name` | 資產名稱 |
| `Protocol` | ProtocolType | `not null;size:10;index` | `protocol` | 協議類型 |
| `Host` | string | `not null;size:255` | `host` | 主機位址 |
| `Port` | int | `not null` | `port` | 埠號 |
| `Description` | string | `size:500` | `description` | 描述 |
| `Active` | bool | `default:true;index` | `active` | 啟用狀態 |
| `CreatedBy` | uint | `not null;index` | `created_by` | 創建者 ID |
| `Username` | string | `size:100` | `username` | 連線帳號；顯示鏡射欄，由服務層自預設帳號同步（見第 3b 節） |
| `PasswordEnc` | string | `type:text` | `-` | 凍結欄：自單向切換起不再寫入的歷史殘值，取密一律走憑證的密文版本（K8s Token 亦同） |
| `PrivateKeyEnc` | string | `type:text` | `-` | 凍結欄，同上 |
| `HasPassword` | bool | - | `has_password` | 是否有密碼；顯示鏡射欄，由服務層自預設帳號同步 |
| `HasPrivateKey` | bool | - | `has_private_key` | 是否有私鑰；顯示鏡射欄，由服務層自預設帳號同步 |
| `AccessPolicy` | *string | `type:varchar(20)` | `access_policy,omitempty` | 存取政策段位 `open`/`reason`/`approval`；NULL＝繼承全域預設鍵 `access_policy_default`（政策掛資產本身，不掛節點） |
| `NodeIDs` | []uint | `-`（非 DB 欄） | `node_ids,omitempty` | 掛載節點 id 集（多歸屬；成員在 `asset_nodes` 表，service 層組裝——**assets 上沒有單欄外鍵**） |
| `NodePaths` | []string | `-`（非 DB 欄） | `node_paths,omitempty` | 掛載節點全路徑顯示（如 `prod / kafka`） |
| `Tags` | string | `size:500` | `tags` | 逗號分隔標籤 |
| `LastTestStatus` | string | `size:20;default:''` | `last_test_status` | 最近手動連測結果（''=未測）。 |
| `LastTestAt` | *time.Time | - | `last_test_at` | 最近連測時間 |
| `LastTestLatencyMS` | int64 | `default:0` | `last_test_latency_ms` | 最近連測延遲（毫秒） |
| `DBName` | string | `size:128` | `db_name` | DB CLI 目標資料庫（僅 mysql/postgres/redis；空＝連預設庫）。 |
| `DBTLSMode` | string | `size:20` | `db_tls_mode` | DB TLS 模式：''＝client 預設 / `disable` / `require` / `verify-ca` / `verify-full`（Postgres=PGSSLMODE verify-full、Redis 等同 verify-ca）。 |
| `DBCACert` | string | `type:text` | `db_ca_cert` | verify-ca/verify-full 用 CA（PEM，選填）。**DB 欄名是 `dbca_cert`，不是 `db_ca_cert`**——GORM 的 `NamingStrategy` 把 `DBCACert` 斷成 `dbca`＋`cert`（`DB`／`CA` 都不在 GORM 的 initialism 清單內），而 `db_ca_cert` 只是 JSON 別名。壓縮前 `assets` 上另有一個真的叫 `db_ca_cert` 的**死欄**（無任何 model 欄對應、零讀寫），已隨本次壓縮自 baseline 移除 |
| `AllowedDatabases` | StringList | `type:text;not null;default:'[]'` | `allowed_databases` | 查詢主控台的執行目標限制（JSON 陣列文字，`[]`＝不限制；僅 mysql/postgres/mssql 可非空）。**射程只到主控台的執行目標**——不是資料庫級的存取控制（那由目標端帳號權限承擔），也不解析 SQL；文字終端會話完全不受本欄影響。協議自上述三者改為其他協議時由伺服端自動清空並留痕（殘值會在協議改回時靜默恢復一份沒人記得設過的限制）。**型別是 text 不是 `jsonb`／`text[]`**：schema 內既無此類欄，為單一欄位引入新型別族會讓備份還原與工具鏈多一個變數；也不是逗號分隔字串——資料庫名稱本身可含逗號與空白。由增量 migration `20260826_db_query_console` 加欄 |
| `RDPSecurity` | string | `size:10` | `rdp_security` | RDP 安全模式：''＝沿現狀 any / `nla` / `tls`。baseline |
| `RDPVerifyCert` | bool | `default:false` | `rdp_verify_cert` | RDP 驗證伺服器憑證（預設 false＝ignore-cert，與現狀一致）。baseline |
| `K8sNamespace` | string | `size:63` | `k8s_namespace` | K8s 目標 namespace（protocol=k8s 必填）。 |
| `K8sPod` | string | `size:253` | `k8s_pod` | 保留相容舊 fixed-pod 資料；新設計連線時選 pod，不再強制必填 |
| `K8sContainer` | string | `size:63` | `k8s_container` | 同上，保留相容 |
| `K8sCACert` | string | `type:text` | `k8s_ca_cert` | API server CA（PEM，選填）。 |
| `K8sInsecureSkipTLS` | bool | `default:false` | `k8s_insecure_skip_tls` | 顯式略過 control plane TLS 驗證（預設 false） |
| `SftpEnabled` | bool | `default:false` | `sftp_enabled` | VNC SFTP 側車檔案傳輸開關。 |
| `SftpPort` | int | `default:22` | `sftp_port` | SFTP 埠（僅 protocol=vnc 使用） |
| `SftpUsername` | string | `size:100` | `sftp_username` | 目標主機 SSH 帳號（與 VNC 密碼分離） |
| `SftpPasswordEnc` | string | `type:text` | `sftp_password_enc` | SFTP 密碼（AES-256-GCM 加密；API 不回明文） |
| `HasSftpPassword` | bool | `default:false` | `has_sftp_password` | 是否已設 SFTP 密碼 |
| `RotationChannel` | string | `size:16;not null;default:''` | `rotation_channel` | 改密通道：`posix_ssh`／`windows_winrm`／`windows_ssh`／`none`；**空字串＝未設定，由 `EffectiveRotationChannel()` 依協定推導**（ssh→`posix_ssh`，其餘→`none`），migration 不回填實值，故升級後既有列的改密行為與升級前逐項相同（回填會讓「管理者設的」與「當初回填的」永遠分不出來）。值域與協定相容性（`windows_*` 限 rdp／ssh、`posix_ssh` 限 ssh）由 service 層驗證；協定改為不相容時伺服端清空本欄與下列五欄並留痕。由增量 migration `20260904_windows_local_account_rotation` 加欄（`character varying(16) NOT NULL DEFAULT ''`） |
| `WinrmScheme` | string | `size:8` | `winrm_scheme,omitempty` | WinRM 連線方式 `http`／`https`（僅 `windows_winrm`，必填）。可空：只在該通道下有意義，對其餘資產強制預設值等於宣稱設定過了。同 migration（`character varying(8)`） |
| `WinrmPort` | int | - | `winrm_port,omitempty` | WinRM 埠；0＝依 scheme 取預設（http 5985／https 5986，`EffectiveWinrmPort()`）。同 migration（`bigint`，可空） |
| `WinrmTLSMode` | string | `size:16` | `winrm_tls_mode,omitempty` | https 的憑證驗證模式 `system`（作業系統信任錨）／`ca`（只信任本資產上傳的 CA）／`insecure`（不驗證，傳輸階梯標風險）；https 必填、http 不得帶值。同 migration（`character varying(16)`） |
| `WinrmCACert` | string | `type:text` | `winrm_ca_cert,omitempty` | `ca` 模式的信任錨（PEM，儲存時驗可解析）。**不加密**：CA 憑證是公開資料，與 `db_ca_cert`、`k8s_ca_cert` 同性質。**列表投影不回本欄**（`fillRotationProjection` 抹去本體、以 `HasWinrmCACert` 代之），只有單筆讀取回傳供編輯回填；理由是傳輸量而非機密。同 migration（`text`） |
| `RotationSSHPort` | int | - | `rotation_ssh_port,omitempty` | `windows_ssh` 通道在 rdp 資產上的目標 SSH 埠，0＝22（`EffectiveRotationSSHPort()`）；ssh 協定資產沿用 `Port`，本欄不參與推導（另設一個埠只會製造兩個可能不一致的事實）。同 migration（`bigint`，可空） |
| `AddressTokenID` | *uint | - | 不輸出 | 連線位址最近一次由哪一把 API token 設定（`address_token_id bigint`，可空，不設外鍵）。token 建立、匯入，或修改後主機或主機金鑰比對用的位址改變時寫入；由登入工作階段修改時，主機改變才清空，只改通訊埠、協定或改密通道時保留。增量 `20261225_executor_token_access` |
| `AddressTokenName` | *string | `size:100` | 不輸出 | 當時的 token 名稱快照（`address_token_name varchar(100)`，可空）；與識別一起寫、一起清。同 migration |
| `AddressTokenAt` | *time.Time | - | 不輸出 | 設定的時刻（`address_token_at timestamptz`，可空）；與識別一起寫、一起清。同 migration |
| `EffectiveChannel` | string | `-`（非 DB 欄） | `effective_rotation_channel,omitempty` | 推導後的有效改密通道，讀取端填入 |
| `HasWinrmCACert` | bool | `-`（非 DB 欄） | `has_winrm_ca_cert` | 是否已設 CA 憑證；列表投影以它取代 PEM 本體 |
| `TransmissionRisks` | []TransmissionRisk | `-`（非 DB 欄） | `transmission_risks,omitempty` | 傳輸風險項（連線通道與改密通道兩者的風險鍵），列表讀取端填入 |

**協議類型常數**:
```go
type ProtocolType string
const (
    ProtocolSSH ProtocolType = "ssh"
    ProtocolRDP ProtocolType = "rdp"
    ProtocolVNC ProtocolType = "vnc"
    // 資料庫協議：本地 CLI 子程序代理，文字流走 sshproxy bridge
    ProtocolMySQL    ProtocolType = "mysql"
    ProtocolPostgres ProtocolType = "postgres"
    ProtocolRedis    ProtocolType = "redis"
    // 取 mssql 而非 sqlserver：Protocol 欄為 size:10
    ProtocolMSSQL ProtocolType = "mssql"
    // K8s 容器 exec：kubectl exec 本地 PTY，同走 bridge
    ProtocolK8s ProtocolType = "k8s"
)
```

**協議判別方法**:
- `IsDatabase()` - mysql / postgres / redis / mssql
- `IsTextTerminal()` - ssh + 資料庫 CLI + k8s（走 sshproxy bridge，指令稽核/錄製/監看/阻斷全沿用）
- `SupportsQueryConsole()` - mysql / postgres / mssql。**與 `IsDatabase()` 刻意不同**：
  redis 是資料庫協議但沒有 SQL 執行單位、結果集與交易態，主控台的整套模型對它不成立。
  `allowed_databases` 可否非空、主控台入口與協議閘一律以本判定為準

**索引（實際 DB 狀態）**:
- migration `v7.6` 將 `idx_assets_name` 改建為 **partial unique index**（`name` 唯一，`WHERE deleted_at IS NULL`）；
  model tag 僅為一般 `index`，實際約束以 v7.6 為準。

**關聯**:
- 節點掛載走 `asset_nodes` M2M（多歸屬）；無 belongs-to 關聯

**GORM Hooks** (定義於 `asset_audit.go`):
- `AfterCreate` / `AfterUpdate` / `AfterDelete` - 自動記錄稽核日誌

---

### 3b. AssetAccount（資產帳號／憑證掛載列）

**表名**: `asset_accounts`
**檔案**: `backend/internal/model/asset_account.go`（稽核結構 `asset_account_audit.go`）
**建表方式**: baseline（`baseline_schema_asset.go`）＋增量 `20260906_credential_library`
（加 `credential_id`／`effective_version_id` 兩欄與 `idx_asset_accounts_credential`）
＋增量 `20260906_credential_library_contract`（卸下 `password_enc`／`private_key_enc` 與
`idx_asset_accounts_credential_group`）＋增量 `20261102_asset_account_purpose`（加 `purpose` 欄與
`idx_asset_accounts_executor`）＋增量 `20261103_asset_account_executor_source`（加 `executor_source` 欄）。兩條 partial unique index 承載本表的資料層不變式：
`idx_asset_accounts_default`（一資產至多一預設帳號）與 `idx_asset_accounts_username`（同資產內帳號名唯一、軟刪列不佔名）；
兩者以 `pg_get_indexdef` 逐字比對釘在 `baselineStructuralAssertions`

一資產多系統帳號。適用 ssh/rdp/vnc/mysql/postgres/redis/mssql；
**k8s 固定單一預設帳號**（token 即身分，連線帶非預設 `account_id` 於連線側回 400）。

**本表不再持有任何密文**：登入秘密的落點是 `credential_secret_versions`（見「48. Credential」起的
四張表），本表退化為**掛載列**——回答「這台主機以哪一筆憑證登入、當下就位在哪一個密文版本」。
共用關係由憑證的 `scope` 與掛載列直接表達，不再有任何隱性的群組識別。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `AssetID` | uint | `not null;index` | `asset_id` | 所屬資產 |
| `CredentialID` | uint | `not null` | `credential_id` | 本掛載所引用的憑證（`credentials.id`）。登入帳號名與密文一律屬憑證，本列只回答「這台以哪筆憑證登入」 |
| `EffectiveVersionID` | *uint | - | `effective_version_id` | 該台當下用以連線的密文版本，**必須屬於 `CredentialID` 那筆憑證**；NULL＝尚未取得任何密文。**連線一律只取本欄**：不依憑證的現行或待生效版本推測、不自動試兩個版本（自動試兩版會製造鎖帳與秘密探測面） |
| `Username` | string | `size:100` | `username` | 登入帳號名的**顯示副本**。真相在 `credentials.username`，連線與改密以憑證上的名字為準；本欄由帳號服務同步維護，供尚未切換的讀取面與唯一索引 `(asset_id, username)` 沿用 |
| `IsDefault` | bool | `default:false;index` | `is_default` | 預設帳號：系統路徑（改密 runner、k8s、SFTP 獨立入口）與未指定 `account_id` 的連線一律走此帳號 |
| `Privileged` | bool | `default:false` | `privileged` | 特權帳號標記（如 root/sa）。**純標示欄**，供 UI 與稽核辨識，不改變授權判定。逐掛載獨立：同一組秘密在不同主機上的特權性可以不同 |
| `AuthMethod` | string | `size:20;default:sql` | `auth_method` | 認證類型的**同步副本**（真相在 `credentials.auth_method`）。值域 `sql`｜`domain`；**1.0 只接受 `sql`**，`domain` 由驗證層明確拒絕（`VALIDATION_ACCOUNT_AUTH_METHOD_UNSUPPORTED`，不靜默降級）。刻意放帳號而非資產：同一台 MSSQL 可同時掛 SQL login 與域帳號，放資產上兩者無法並存 |
| `Note` | string | `size:255` | `note` | 備註 |
| `Purpose` | string | `size:16;not null;default:login` | `purpose` | 掛載用途：`login`（人員登入帳號）｜`executor`（堡壘機專用帳號：平台代為執行管理工作時登入目標機的身分）。`executor` 列永不為預設、標為特權，不進連線、帳號列表、授權、申請與帳號目標的改密路徑，只經 `/assets/:id/executor` 端點設定與清除。部分唯一索引 `idx_asset_accounts_executor`（`asset_id`，`WHERE purpose = 'executor' AND deleted_at IS NULL`）保證每資產至多一筆；「不得為預設」與「同一筆憑證的掛載用途一致」在服務層交易內維護 |
| `ExecutorSource` | string | `size:16;not null;default:''` | `executor_source` | 執行身分的設定來源：`generate`（平台產生金鑰）｜`inline`（直接輸入）｜`shared`（共用憑證）｜`convert`（由既有帳號轉換）；空字串＝未記錄（登入帳號，或本欄加入前設定的執行身分）。只在設定與更換執行身分時寫入；讀取端點遇空值整欄省略。來源不由審計反查（審計可被保留期限清除） |

**`username` 與 `auth_method` 是同步副本，不是唯讀欄**：兩者仍由帳號服務寫入（帳號更新、
資產表單對預設帳號的追趕同步），並由連線解析在憑證讀不到名字時回退讀取、由釘住名比對、
稽核列與唯一索引 `idx_asset_accounts_username` 讀取。把它們卸下要跨五個套件改讀取面與唯一索引，
是獨立的一件事，不在本次收縮的範圍內。

**`credential_group` 這一欄在資料庫裡還在，model 已不再宣告它**。它由增量
`20260903_rotation_evidence_report` 建立，本版起零寫入者，**唯一讀者是解封後的存量轉換**
（`credential_secret_conversion.go` 的既有隱性共用關係合併）。它不能由段 1 的收縮 migration
卸下——解封後佇列必然晚於段 1 的全部 migration，先卸欄會讓該轉換在「欄位不存在」上失敗，
而合併與密文欄位身分改綁同一個交易，一起回滾的後果是搬移進來的密文永遠停在舊的欄位身分上、
取密路徑全面失敗。該欄於 `schema_parity_test.go` 的 `baselineColumnExceptions` 具名登記唯一讀者，
留待下一版在轉換退場之後移除。其索引 `idx_asset_accounts_credential_group` 已隨收縮卸下。

**索引與 default 語義**:
- Partial unique index `idx_asset_accounts_default` - `(asset_id) WHERE is_default AND deleted_at IS NULL`
  ——DB 層只保證「**至多一個** default」。
- Partial unique index `idx_asset_accounts_username` - `(asset_id, username) WHERE deleted_at IS NULL`
  ——同資產同名歧義防護（授權綁 username 字串，重名會使授權指向不唯一）。
- Partial unique index `idx_asset_accounts_credential` - `(asset_id, credential_id) WHERE deleted_at IS NULL`
  ——同一筆憑證不重複掛同一資產。由 `20260906_credential_library` 於**存量搬移之後**建立：
  回填前全部存量列的 `credential_id` 都是 0，同一資產有兩個帳號時先建索引必然撞鍵。
- 「**有帳號必有 default**」不在 DB 層，由服務層交易維護：建立首個帳號強制 `IsDefault=true`；
  刪除 default 時若資產尚有其他帳號則拒絕（`RULE_ACCOUNT_DEFAULT_REQUIRED`）；
  set-default 於同一交易內先清舊 default 再設新 default（不讓 partial unique index 中途看到兩筆）。
- **零帳號資產合法**（原本即無憑證的資產；刪除唯一帳號時同步清空 `assets` 的顯示欄）。

**刪除一筆掛載不更動目標主機上的密碼**：`DELETE` 只軟刪本列，憑證的密文版本列不刪。被刪的若是某筆
專用憑證的唯一掛載，該憑證於同一交易一併刪除；共用憑證留著，只是少一個掛載。

**與 `assets` 內嵌憑證的關係（單向切換）**: 服務層把資產上的內嵌憑證**原樣複製**為
一筆 IsDefault 帳號。此後讀寫一律走本表與其憑證，
`assets.username` 與 `assets.has_password`／`has_private_key` 降為**顯示鏡射欄**（服務層以
`UpdateColumns` 自 default 帳號同步這三欄，不動 `assets.updated_at`）。
`assets.password_enc` 與 `private_key_enc` 則自單向切換起**凍結、不再寫入**：秘密的來源改為
該掛載就位版本上的密文，兩欄留在表上的是切換當時的歷史殘值，不是現行憑證的鏡射。
`PUT /assets/:id` 的憑證欄位透明轉寫 default 帳號所引用的憑證。

**稽核**: 不掛 GORM hook（hook 拿不到 diff），由 service 顯式呼叫
`RecordAssetAccountAudit`；操作類型 `create`/`update`/`delete`/`set_default`，
Details **只記被變更的欄位名稱**，永不含密文或明文憑證（稽核庫讀取面遠比憑證欄寬）。

**會話快照**: `sessions.account_id` + `sessions.account_username` 雙快照，
寫入後永不隨帳號改名／刪除更新——只存 FK 不足以保證不可否認性。

---

### 4. AssetGroup（資產節點）

**表名**: `asset_groups`
**檔案**: `backend/internal/model/asset.go`
**建表方式**: baseline（`baseline_schema_asset.go`），含 `idx_asset_groups_sibling_name`＝
`UNIQUE (COALESCE(parent_id, 0), name) WHERE deleted_at IS NULL`——**表達式** partial unique，
GORM tag 既表達不了 `COALESCE` 也表達不了謂詞；拿掉它同層即可出現重名節點

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `Name` | string | `not null;size:100` | `name` | 節點名稱（同層唯一，見下） |
| `Description` | string | `size:500` | `description` | 描述 |
| `ParentID` | *uint | `index` | `parent_id,omitempty` | 父節點（自參照；NULL＝根節點） |

> 資產分組為**節點樹**：parent_id 自參照、
> 深度上限 10（service 層驗證）、環路檢查、僅空節點可刪（連動軟刪節點授權與 approver 範圍）。
> 名稱唯一自全域改**同層唯一**：`idx_asset_groups_sibling_name`＝
> `UNIQUE (COALESCE(parent_id, 0), name) WHERE deleted_at IS NULL`（表達式索引，根層彼此也互斥）。
> 政策不掛節點（鐵則）。

---

### 4b. AssetNode（資產×節點成員）

**表名**: `asset_nodes`
**檔案**: `backend/internal/model/asset.go`
**建表方式**: baseline（`baseline_schema_asset.go`），含 `(asset_id, node_id)` 唯一索引

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 掛載時間 |
| `AssetID` | uint | `not null;index` | `asset_id` | 資產 |
| `NodeID` | uint | `not null;index` | `node_id` | 節點（asset_groups.id） |

**索引**: `idx_asset_nodes_asset_node`＝`UNIQUE (asset_id, node_id)`（ON CONFLICT 冪等依據）。
**語義**: 多歸屬 M2M（一資產可掛多節點；零掛載＝未分組）；硬刪（掛/摘即增刪列，變更稽核在 service 層記 `node_ids` 舊→新）。授權解析的子樹展開：授權節點 N 涵蓋資產 A ⟺ N ∈ A 的掛載節點或其任一祖先（遞迴 CTE，無快取即時查詢）。

---

### 5. Session（連線會話）

**表名**: `sessions`
**檔案**: `backend/internal/model/session.go`
**建表方式**: baseline（`baseline_schema_audit.go`），含 `idx_sessions_session_id` 唯一索引；
**baseline 的 audit 域僅有的兩條外鍵都在本表**（`fk_sessions_user`→`users(id)`、`fk_sessions_asset`→`assets(id)`）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `SessionID` | string | `uniqueIndex;not null;size:100` | `session_id` | 唯一會話 ID |
| `Status` | SessionStatus | `not null;size:20` | `status` | 會話狀態 |
| `Protocol` | ProtocolType | `not null;size:10` | `protocol` | 協議類型 |
| `UserID` | uint | `not null` | `user_id` | 用戶 ID |
| `AssetID` | *uint | - | `asset_id` | 資產 ID（可選，手動連線可為 NULL；migration `v6.1` 改 nullable） |
| `ClientIP` | string | `size:50` | `client_ip` | 客戶端 IP |
| `StartTime` | time.Time | - | `start_time` | 開始時間 |
| `EndTime` | *time.Time | - | `end_time` | 結束時間 |
| `Duration` | int | - | `duration` | 持續時間（秒） |
| `EndReason` | string | `size:20;default:normal` | `end_reason` | 斷線原因（session-reconciliation）。 |
| `DBConsole` | bool | `not null;default:false` | `db_console` | 本會話是否為查詢主控台會話（否＝文字終端或圖形會話）。會話列表的標記、詳情頁的指令卡欄位、監看頁的呈現皆以本欄分流。由增量 migration `20260826_db_query_console` 加欄（`boolean NOT NULL DEFAULT false`，存量列一律 false） |
| `RecordingPath` | string | `size:500` | `recording_path` | 錄製檔案路徑 |
| `RecordingSize` | int64 | - | `recording_size` | 錄製檔案大小（bytes）：**錄影落地確認當下的量測值，不是檔案最終大小**。文字錄影（`.cast`）的 fd 由後端自持，錄製器 `Stop()` 返回即完成 flush 與 close，故為精確值；圖形錄影（`.guac`）的 fd 由 guacd 持有，其收尾尾段（釋放顯示層時送出的 dispose 指令）寫入於後端量測之後，而協議層不提供收尾完成訊號、guacd 亦不會先行關閉與後端之間的連線，後端不存在可用的同步點——故圖形路徑的本欄**恆小於或等於**磁碟實際大小（方向恆為少記），差額限於收尾尾段、不隨會話長度或錄影檔大小成長（上界推導見 `backend/internal/recorder/graphics_teardown_slack.go`）。**不得作為錄影完整性、稽核對帳或配額判定的依據**：儲存量統計走磁碟實測（`GetRecordingStats` 的 `filepath.Walk`），不讀本欄；同一份錄影另有即時量測的 `RecordingMetadata.file_size`（每次呼叫當下 `os.Stat`），兩者不同源、不保證相等 |
| `HasRecording` | bool | `default:false` | `has_recording` | 是否有錄製 |
| `RecordingError` | string | `type:text` | `recording_error` | 錄影失敗原因：非空＝錄影缺失或不完整（只記首因），前端據此顯「無錄影」標示。** 起語義改為存 cause 機器碼**（與 `audit_failure_events.cause_code` 同一組 `model.Cause*` 常數）而非中文散文，前端 tooltip 按碼查譯；schema 未變（仍為 text，無 migration），dev 階段不轉存量——既有列殘留散文，新列一律存碼 |
| `RecordingStartedAt` | *time.Time | - | `recording_started_at` | 錄影的時間原點：回放的 elapsed=0 對應的絕對時刻。**不等於 `start_time`**——文字終端的錄製器在會話建檔之後才啟動（認證＋PTY 就緒，差為正），圖形的 guacd 握手則在建檔之前完成（差為負）。缺這一欄，`/sessions/:id?t=` 深連結只能拿 `start_time` 當原點，文字終端偏早、圖形偏晚而**跳過目標事件**。NULL＝無錄影或存量會話，前端據此退回未校正值並在畫面明示。baseline 建欄（nullable；全新安裝無歷史列可回填） |
| `OffsiteObjectID` | *uint | - | `offsite_object_id` | 離機保管帳冊列的指標（→ `offsite_objects.id`，邏輯外鍵，不建 FK 約束）。NULL＝本會話的錄影尚未（或不會）進入離機佇列。由增量 migration `20260825_evidence_offsite` 加欄 |
| `OffsiteStatus` | string | `size:20;not null;default:''` | `offsite_status` | 帳冊 `state` 的**顯示用快取**，值域＝帳冊七態 ∪ 回填掃描的兩個分類（`skipped_missing`／`skipped_expired`，兩者**不建帳冊列**）∪ 空字串。**所有決策邏輯只讀帳冊**，本欄只供列表與詳情頁免 join；與帳冊短暫不一致不影響正確性。同一條 migration 加欄 |
| `AccountID` | uint | `index` | `account_id` | 帳號雙快照：連線所用的 `asset_accounts.id`；0＝未帶帳號（歷史會話／零帳號路徑）。 |
| `AccountUsername` | string | `size:100` | `account_username` | 帳號雙快照：**連線當下**的帳號 username。只存 FK 不足以保證不可否認性——帳號改名／刪除會洗掉「當時用哪個帳號連的」；寫入後永不隨帳號變動更新（沿 K8s 六欄不可變快照先例） |
| `K8sNamespace` | string | `size:63` | `k8s_namespace` | K8s 快照：namespace。 |
| `K8sPod` | string | `size:253` | `k8s_pod` | K8s 快照：pod 名稱 |
| `K8sPodUID` | string | `size:40` | `k8s_pod_uid` | K8s 快照：pod UID（pod 短命且名稱可複用，釘 UID 才有不可否認性） |
| `K8sContainer` | string | `size:63` | `k8s_container` | K8s 快照：container |
| `K8sImage` | string | `size:255` | `k8s_image` | K8s 快照：image |
| `K8sNode` | string | `size:253` | `k8s_node` | K8s 快照：node |

**Agent 關聯**（增量 `20260921_identity_agent_principal`）：
`agent_token_id`（bigint NULL，FK agent_tokens(id)，JSON `agent_token_id`）為按 token 收線的錨；
`access_request_id`（bigint NULL，JSON `access_request_id`）為後續任務信封的錨。
既有列皆 NULL、無回填；此增量不新增其他會話主體或快照欄位。

**認證溯源欄位**（`auth_provider_id`、`auth_epoch`；
含索引 `idx_sessions_auth_provider_id`）:
- `auth_provider_id`（BIGINT，nullable）：建立本連線的憑證由哪個 `oidc_providers.id` 認證；NULL／0＝本地或 LDAP。
- `auth_epoch`（BIGINT NOT NULL DEFAULT 0）：兌換當下的 provider 世代快照。
- 兩欄**僅為溯源快照，不作授權判定**——授權一律於兌換點現查 DB 的 `enabled` 與世代。
  provider 停用／刪除時據 `auth_provider_id` 找出須終斷的協議連線；
  **禁止以「查外部身分表反推 provider」代替**（混合帳號會被誤標，導致停用時誤殺本地會話）。

**會話狀態常數**:
```go
type SessionStatus string
const (
    SessionStatusActive       SessionStatus = "active"       // 活動中
    SessionStatusDisconnected SessionStatus = "disconnected" // 已斷線
    SessionStatusClosed       SessionStatus = "closed"       // 已關閉
)
```

**斷線原因值**（`end_reason`）: `normal` / `idle_timeout` / `max_duration`/ `admin_terminate`（管理員強制終止＋帳號停用收線）/ `user_terminate`（一般 user 自助終止自己的連線）/ `backend_restart`（啟動清掃殘留 active）/ `orphaned`（週期偵測無活連線的孤兒 session）/ `revoked`（臨時授權提前撤銷＋`access_revoke_disconnect` 開啟時的收線）／`block_clear_failed`（指令阻斷後清遠端行緩衝失敗，fail-close 主動收線）
／`target_closed`（查詢主控台：與目標資料庫的連線中斷）／`slow_consumer`（查詢主控台：外送佇列滿，
不無界緩衝——無界緩衝會把一個慢客戶端變成整個行程的記憶體風險）。
**欄型為 varchar 且無 CHECK**——新增原因值不需改 schema，
故 `20260826_db_query_console` 登記後兩值時**沒有任何 DDL**

**索引列表**（以 `pg_indexes.indexdef` 實測為準）:
- `idx_sessions_session_id` - UNIQUE `(session_id)`
- `idx_sessions_account_id` - `(account_id)`
- `idx_sessions_auth_provider_id` - `(auth_provider_id)`
- `idx_sessions_deleted_at` - `(deleted_at)`
- `idx_sessions_user_start` - `(user_id, start_time)`，調查工作台人樞紐的會話類 keyset 查詢
- `idx_sessions_asset_start` - `(asset_id, start_time)`，同上的資產樞紐側
- `idx_sessions_client_ip_start` - `(client_ip, start_time)`，調查工作台**位址樞紐**的會話查詢與三表 join
  皆以 `sessions.client_ip` 為鍵，時間窗 keyset 需第二鍵。**由增量 migration `20260826_source_ip_forensics`
  建立**（DDL 逐字：`CREATE INDEX idx_sessions_client_ip_start ON sessions USING btree (client_ip, start_time)`），
  非 baseline
- `idx_sessions_offsite_backfill` - **部分索引** `(id) WHERE ((offsite_object_id IS NULL) AND has_recording)`
  ——離機回填掃描的取件面（有錄影而尚未建帳冊列者）。由增量 migration `20260825_evidence_offsite` 建立，非 baseline
- `idx_sessions_offsite_retention` - **部分索引** `(end_time) WHERE (offsite_object_id IS NOT NULL)`
  ——保留清理段以會話結束時刻掃出已有帳冊物件的列。同一條 migration，非 baseline

> 上述兩條部分索引**只存在於 migration DDL**，不在 model 的 GORM tag 上：其 `WHERE` 涉及
> `has_recording` 與本欄的 `IS NOT NULL`，tag 表達得出但會使 `Session` model 承載離機子系統的查詢面知識
> （沿 `audit_export_jobs` 部分索引只留 DDL 的既有取捨）。

**關聯**:
- `User *User` - 屬於（透過 `UserID`）
- `Asset *Asset` - 屬於（透過 `AssetID`，可選）

---

### 6. AssetAuthorization（資產授權）

**表名**: `asset_authorizations`
**檔案**: `backend/internal/model/asset_authorization.go`
**建表方式**: baseline（`baseline_schema_authz.go`）。兩條 inline CHECK 承載主客體互斥不變式——
`chk_auth_target`（客體 asset XOR asset_group）與 `chk_authz_subject_xor`（主體 user XOR user_group）；
四條複合唯一索引皆為 partial（`WHERE deleted_at IS NULL AND source <> 'ticket'`），使撤銷後重授不撞唯一衝突、
且臨時授權與常設授權可並存

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primaryKey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除（撤銷＝軟刪） |
| `UserID` | *uint | `uniqueIndex:idx_*`（nullable，migration 20260717 放寬） | `user_id,omitempty` | 被授權用戶（主體之一） |
| `UserGroupID` | *uint | `uniqueIndex:idx_*` | `user_group_id,omitempty` | 被授權使用者群組（主體之一） |
| `AssetID` | *uint | `uniqueIndex:idx_*;index:idx_asset` | `asset_id,omitempty` | 資產 ID（客體之一） |
| `AssetGroupID` | *uint | `uniqueIndex:idx_*` | `asset_group_id,omitempty` | 資產分組 ID（客體之一） |
| `Permission` | PermissionType | `type:varchar(20);not null;uniqueIndex:idx_*` | `permission` | 權限類型 |
| `DateStart` | *time.Time | - | `date_start,omitempty` | 時效窗起（空＝不設限；來源限核准流，管理 API 不接受手填） |
| `DateExpired` | *time.Time | - | `date_expired,omitempty` | 時效窗迄（空＝永久；到期語義＝解析不命中，記錄留存供稽核） |
| `Source` | string | `type:varchar(20)` | `source` | 授權來源 `manual`（預設，BeforeCreate 空值回填）/ `ticket`（核准流臨時授權，帶時效窗） |
| `Accounts` | AccountScope（`[]string`） | `type:text`（DB 端 NOT NULL DEFAULT `["@ALL"]`） | `accounts,omitempty` | 帳號範圍：`["@ALL"]`＝客體範圍內資產全部帳號（行為與多帳號前一致），或具名 username 清單（語義＝範圍內資產上的同名帳號）。**不參與唯一索引**——帳號範圍是授權列屬性、非去重維度（收緊範圍＝改既有列，不是新增列）。 |
| `GrantedBy` | uint | `not null` | `granted_by` | 授權者 ID（ticket 列＝核准人；自動核准因 FK 記申請人＋申請單 auto_approved 標記辨識） |
| `RestoreGeneration` | string | `size:64;not null;default:''` | `-`（不出現在 API 回應） | 臨時授權（`source='ticket'`，含破窗）核准當下的還原世代；常設授權恆為空字串。還原交易把未刪除、未到期的 ticket 列設為「現在到期」（沿用到期語義，記錄留存），兌換 SQL 不另比對本欄。由增量 `20261017_permission_state_attestation` 加欄 |

**權限類型常數**（兩階制，移除 manage）:
```go
type PermissionType string
const (
    PermissionView    PermissionType = "view"    // 檢視資產資訊
    PermissionConnect PermissionType = "connect" // 連線到資產（含 view）
    // Deprecated: manage 已移除——API binding 拒收，僅歷史軟刪列殘留此值
    PermissionManage  PermissionType = "manage"
)
```
**約束與索引**（baseline 建出的形狀）:
- CHECK 約束 `chk_authz_subject_xor` - UserID 與 UserGroupID 恰好一個非 NULL（主體 XOR）
- CHECK 約束 `chk_auth_target` - AssetID 與 AssetGroupID 恰好一個非 NULL（客體 XOR）
- 四條複合唯一索引對應主體×客體四種組合，**全部 partial**（`WHERE deleted_at IS NULL AND source <> 'ticket'`）：排除軟刪列，
  否則「撤銷後重新授權」會撞唯一衝突；排除 `ticket` 列，讓臨時授權可與常設授權同組合並存、
  不佔手動授權的去重空間：
  - `idx_user_asset_permission` - (user_id, asset_id, permission)
  - `idx_user_group_permission` - (user_id, asset_group_id, permission)
  - `idx_ugroup_asset_permission` - (user_group_id, asset_id, permission)
  - `idx_ugroup_agroup_permission` - (user_group_id, asset_group_id, permission)
- Partial index `idx_user_asset` - (user_id, asset_id) WHERE asset_id IS NOT NULL（v7.5）
- Partial index `idx_user_group` - (user_id, asset_group_id) WHERE asset_group_id IS NOT NULL（v7.5）

**關聯**:
- `User User` / `UserGroup *UserGroup` - 屬於（主體，二擇一）
- `Asset *Asset` / `AssetGroup *AssetGroup` - 屬於（客體，二擇一）
- `GrantedByUser User` - 屬於（授權者）

**GORM Hooks 與方法**:
- `BeforeCreate` - 驗證主體恰一（UserID XOR UserGroupID）與客體恰一（AssetID XOR AssetGroupID）；主要約束由 DB CHECK 保證
- `ActiveWithin(now)` - 判定指定時刻是否在時效窗內（空值＝不設限）

**權限解析語義**（`repository/asset_authorization_repository.go` 唯一入口）：主體條件為 `user_id = ?` OR `user_group_id IN (成員群組子查詢)`，客體含直授與資產分組，四路徑聯集取最高等級；僅計入時效窗內授權（時刻參數由呼叫端注入，非 DB NOW()，求跨 SQLite 可攜）；無 deny、無「個人優先」覆蓋語義。

---

### 7. AuditLog（稽核日誌）

**表名**: `audit_logs`
**檔案**: `backend/internal/model/audit_log.go`
**建表方式**: baseline（`baseline_schema_audit.go`），含 `idx_audit_idempotency`＝`UNIQUE (idempotency_uuid)`
（冪等寫入的衝突目標）與 8 條查詢索引，另由增量 `20261113_api_tokens` 加 `idx_audit_api_token_created`；本表不建任何外鍵

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | `index:idx_audit_created_at` | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `-` | 更新時間（隱藏） |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `Action` | AuditAction | `type:varchar(32);not null;index:idx_*` | `action` | 操作類型 |
| `Resource` | AuditResource | `type:varchar(20);not null;index:idx_*` | `resource` | 資源類型 |
| `ResourceID` | *uint | `index:idx_audit_resource` | `resource_id` | 資源 ID |
| `Status` | AuditStatus | `type:varchar(20);not null;index:idx_*` | `status` | 操作狀態 |
| `AssetID` | *uint | `index:idx_audit_asset_created,priority:1` | `asset_id,omitempty` | 資產主體鍵。調查工作台的資產樞紐**只認本欄**，SHALL NOT 以 `(resource, resource_id)` 冒充——`(resource, resource_id)` 對改密計畫、授權列等實體會記成 `resource=asset` 而 `resource_id` 是計畫 id／授權列 id，據此反查會把別的實體的事件掛到這台資產上（假事件比遺漏更糟）。主體在**寫入期**釘在來源列上，與 sessions／session_commands／command_alerts 既有的 `user_id`＋`asset_id` 冗餘慣例一致。指標型可為 NULL：非資產類動作留空，**不得以 0 冒充「無資產」**。納入 HMAC 蓋章 payload 但走 `omitempty`——nil 時位元組與加欄前相同，既有已蓋章列零誤判。寫入端由 `cmd/server/audit_points_asset_pivot_guard_test.go` 逐產生點登記守衛 |
| `APITokenID` | *uint | `index:idx_audit_api_token_created,priority:1` | `api_token_id,omitempty` | 經 API token 認證的操作所寫的列帶該 token 的識別，其他列為 NULL。與 `CreatedAt` 的 priority 2 合成複合索引 `(api_token_id, created_at)`，供依 token 查詢操作紀錄。納入逐列完整性驗證碼的涵蓋範圍；NULL 時不進入簽章內容，故既有列的驗證碼不變（增量 `20261113_api_tokens`） |
| `APITokenName` | *string | `type:varchar(100)` | `api_token_name,omitempty` | 寫入當下的 token 名稱快照（token 撤銷或改名不影響歷史列）；NULL 規則與完整性涵蓋同上 |
| `UserID` | uint | `not null;index:idx_audit_user_created,priority:1` | `user_id` | 操作者 ID。與 `CreatedAt` 的 priority 2 合成複合索引 `(user_id, created_at)` |
| `Username` | string | `type:varchar(100);not null` | `username` | 操作者名稱（反正規化） |
| `Method` | string | `type:varchar(10)` | `method` | HTTP 方法 |
| `Path` | string | `type:varchar(500)` | `path` | 請求路徑。**入庫前受長度收口**（見表後「字串欄位長度收口」）——`:id` 型路由可吸收任意長度，未收口時一個零憑證的超長路徑請求即可使整批 INSERT 回滾並沖掉同批的真實記錄 |
| `ClientIP` | string | `type:varchar(50);index:idx_*` | `client_ip` | 客戶端 IP（支援 IPv6） |
| `StatusCode` | int | - | `status_code` | HTTP 狀態碼 |
| `Duration` | int | - | `duration_ms` | 響應時間（毫秒）。**DB 欄名是 `duration`**——`duration_ms` 只是 JSON 別名 |
| `RequestBody` | string | `type:text` | `request_body` | 請求內容（脫敏） |
| `ErrorMsg` | string | `type:text` | `error_msg` | 錯誤訊息 |
| `Details` | string | `type:text` | `details` | 變更詳情（JSON） |
| `RequestID` | string | `type:varchar(100);index:idx_*` | `request_id` | 追蹤 ID |
| `IntegrityHMAC` | string | `type:varchar(64)` | `-` | 逐列完整性驗證碼（PCI 10.3.4；HMAC-SHA256 hex）。由 `AuditLog.BeforeCreate` 註冊 hook 蓋章，覆蓋**全部入庫路徑**（middleware 批次、asset GORM hook、file_tap、k8s cp）——**「入庫」二字是刻意的（誠實邊界 R2）**：檔案降級（`AuditLogService.writeToFile`）與佇列滿載丟棄的事件不進 DB、不經本 hook，既無 HMAC 也無 key_version，故 SHALL NOT 表述為「覆蓋全部寫入路徑」；基準前歷史列為空，基準後仍空即判不符（以列 id 對比 IntegrityBaseline.max_log_id 判定） |
| `KeyVersion` | int | migration default 0 | `-` | 蓋章鑰版本。0＝legacy 派生鑰快照（凍結為 audit_integrity DataKey v0，JWT_SECRET 輪替不影響歷史驗章），>=1 為系統生成的版本化鑰。驗證按列 KeyVersion 取對應鑰 |
| `IdempotencyUUID` | *string | `type:varchar(64);uniqueIndex:idx_audit_idempotency` | `-` | 封存期留痕回灌的冪等鍵。B 模式封存期的解封嘗試先寫入定長環狀 journal，解封後回灌稽核；回灌為 **at-least-once**，故以本欄的唯一索引保證重複回灌不產生重複列。**一般稽核列為 NULL**（唯一索引對 NULL 不生效）。合成的聚合列另以 `(journal_uuid, 起始 seq, 結束 seq)` 導出確定性 ID 填入本欄——聚合列無個別事件 uuid，若不給確定性鍵，checkpoint 未落盤而重跑時同一區間會重複入稽核 |
| `IdempotencyUUID` | *string | `type:varchar(64);uniqueIndex:idx_audit_idempotency` | `-` | 回灌冪等鍵。封存期 journal 的 at-least-once 回灌以此去重：個別事件列用 journal 的確定性事件 ID，合成聚合列用 `(journal_uuid, 起始 seq, 結束 seq)` 導出的確定性 ID。**可為 NULL 且必須是指標**——一般稽核列不帶此鍵，若用空字串則唯一索引會讓第二筆一般稽核列直接寫入失敗；多個 NULL 在 Postgres 與 SQLite 的唯一索引下皆允許並存 |

**字串欄位長度收口**（`backend/internal/model/audit_log_bounds.go`）：
`AuditLog.BeforeCreate` 在**蓋章之前**把字串欄位收進各自 gorm 標籤宣告的上界內（上界由標籤
**反射導出**，不寫對照表——手寫表與 schema 雙向漂移都不會有測試轉紅），以字元（rune）而非
位元組計。被截斷的值保留**逐字為真的前綴**並附 `…[trunc len=N sha256=…]` 標記。
**順序不可對調**：HMAC 涵蓋這些欄位，先蓋後截即存值與章不符，鏈驗證會把正常寫入報成竄改。
**誠實邊界**：該標記寫在使用者可控的欄位本身，攻擊者可構造長度恰好等於上界、尾端自帶合法
形態標記的請求，故 `len=`／指紋只是線索而非防偽保證（規格明載，見 `openspec/specs/audit-coverage/`）；
完整原值另存於 access log（無長度上界、會輪替、不受鏈保護，屬補充證據）。
**本項不改 schema、無 migration**——收口的是寫入值，不是欄位宣告。

**操作類型常數**:
```go
type AuditAction string
const (
    ActionCreate  AuditAction = "create"
    ActionRead    AuditAction = "read"
    ActionUpdate  AuditAction = "update"
    ActionDelete  AuditAction = "delete"
    ActionExecute AuditAction = "execute"
    ActionLogin   AuditAction = "login"
    ActionLogout  AuditAction = "logout"

    // SFTP 檔案操作
    ActionFileList     AuditAction = "file_list"
    ActionFileUpload   AuditAction = "file_upload"
    ActionFileDownload AuditAction = "file_download"
    ActionFileMkdir    AuditAction = "file_mkdir"
    ActionFileDelete   AuditAction = "file_delete"
)
```

**資源類型常數**:
```go
type AuditResource string
const (
    ResourceAsset     AuditResource = "asset"
    ResourceSession   AuditResource = "session"
    ResourceRecording AuditResource = "recording"
    ResourceUser      AuditResource = "user"
    ResourceAuth      AuditResource = "auth"
    ResourceFile      AuditResource = "file"
    ResourceSecurityPolicy AuditResource = "security_policy" // 安全政策變更（PCI 10.2.2）
    //：告警審閱處置 / 稽核證據匯出 / 週期性存取複審
    ResourceCommandAlert AuditResource = "command_alert" // PCI 10.4.1
    ResourceAuditExport  AuditResource = "audit_export"  // PCI 10.5.1
    ResourceAccessReview AuditResource = "access_review" // PCI 7.2.4
)
```

**狀態常數**:
```go
type AuditStatus string
const (
    StatusSuccess AuditStatus = "success"
    StatusFailure AuditStatus = "failure"
    StatusDenied  AuditStatus = "denied"
)
```

**狀態語義與拒絕細節**（`backend/internal/middleware/denial_audit.go`）:

`status` 由審計中介層單點判定，順序如下：
1. 請求脈絡上有拒絕分類標記者記 `denied`。標記由能力拒絕、範圍拒絕與 API token 閘門拒絕的寫出函式設定，寫出函式本身不寫審計列；該請求的審計列由審計中介層讀取標記後寫入；範圍拒絕對外回 404，仍記 `denied`，不依狀態碼記為 `failure`。整批無法操作（對外回 `NOTFOUND_BATCH_ITEMS_UNAVAILABLE`）同樣記 `denied`。
2. 無標記：HTTP 2xx 記 `success`，403 記 `denied`，其餘記 `failure`。非由範圍判定產生的 404（例如全域主體查無資源）因此維持 `failure`，且不帶 `denial` 鍵。

規則拒絕（主體具備能力，被業務規則、目標狀態或主體類別擋下；含與能力拒絕共用 `AUTH_PERMISSION_DENIED` 者）不留分類標記，`details` 沿用各自的原因鍵（例如 `deny_reason`），不會被記成缺少某個權限點。

對外回應不再攜帶的拒絕細節寫入 `details`（JSON 物件）。只新增下列五個鍵，與既有鍵（查詢摘要、`deny_reason` 等）合併時**只補不覆寫**：同名鍵已存在時保留既有值；既有 `details` 不是 JSON 物件時原樣保留並記日誌，不以拒絕細節取代。

| 鍵 | 出現於 | 值 |
|---|---|---|
| `denial` | 所有帶標記的拒絕 | `capability`（能力拒絕）、`scope`（範圍拒絕）或 `api_token`（API token 閘門拒絕） |
| `basis` | `denial=capability`、`denial=api_token` | 能力拒絕的判定依據：`all_of`（需全部所列權限點）、`any_of`（持其一即可）、`reserved`（保留給特定內建身分或資格的操作）、`unregistered`（未登錄路由的預設拒絕）。API token 閘門拒絕的依據：`read_only`（每個授權角色皆為唯讀而端點性質不是讀）、`forbidden_route`（端點不對 API token 開放、未登錄或查無） |
| `required` | `denial=capability` | 逗號分隔：`all_of`／`any_of` 為權限點鍵；`reserved` 為受控條件值 `superadmin`、`superadmin_or_auditor`、`approver_eligibility`、`revoke_eligibility` 之一；`unregistered` 為空字串 |
| `scope_reason` | `denial=scope` | 受控原因碼：`out_of_scope`（範圍外、已刪除與不存在同一值）、`resolver_missing`、`topology_unavailable`、`kind_unmapped`（資源種類未登記，對外回能力拒絕的 403 單一形狀）、`batch_items_unavailable`（整批無法操作） |
| `count` | `scope_reason=batch_items_unavailable` | 無法操作的筆數（十進位整數字串） |

新增的拒絕細節不含目標、節點、使用者或群組的名稱或識別碼；此限制不及於同一列原有的 `details`。所需權限點與保留條件只在這裡出現，不在對外回應中。操作日誌與每日審閱把 `denial=capability` 與 `denial=scope` 分別歸為可讀原因 `authz_capability_denied`、`authz_scope_denied`，`denial=api_token` 依 `basis` 歸為 `authz_api_token_read_only`、`authz_api_token_forbidden_route`（三語文案齊備），其餘原因分類不受影響。

本節只描述 `details` 的內容與 `status` 的判定，不改欄位、索引與 migration。

**索引列表**（以 `pg_indexes.indexdef` 實測為準，非照抄宣告）:
- `idx_audit_created_at` - `(created_at)`
- `idx_audit_action_status` - `(action, status)`
- `idx_audit_resource` - `(resource, resource_id)`
- `idx_audit_user_created` - `(user_id, created_at)`，人樞紐的 keyset 查詢
- `idx_audit_asset_created` - `(asset_id, created_at)`，資產樞紐的 keyset 查詢

> 上列兩條的權威定義在 `baseline_schema_audit.go`；gorm tag 只是文件。
> 兩者的欄序等價由 `backend/internal/database/index_declaration_parity_test.go`
> （tag 宣告 vs `pg_index` 目錄實際欄序逐條比對）把關——**複合索引的欄序寫錯不會有任何症狀**，
> 查詢照樣回正確結果，只是走不到索引，故必須由守衛而非人眼確認。
- `idx_audit_client_ip` - `(client_ip)`
- `idx_audit_request_id` - `(request_id)`
- `idx_audit_idempotency` - UNIQUE `(idempotency_uuid)`
- `idx_audit_logs_deleted_at` - `(deleted_at)`

**GORM Hooks**:
- `BeforeCreate` - 確保 CreatedAt 設置（HMAC 涵蓋時戳，必須在此定值）＋經註冊 hook 蓋完整性 HMAC
- `AfterCreate` - 經註冊 hook tee 入 syslog 離機轉發（PCI 10.3.3，覆蓋全部**入庫**路徑；未入庫的降級事件同樣不轉發）
- `BeforeUpdate` - **禁止更新**（稽核日誌不可變）
- `BeforeDelete` - **禁止 ORM 刪除**（含 Unscoped 硬刪；唯一刪除路徑為保留政策原生 SQL）

---

### 8. SessionCommand（指令與查詢語句稽核記錄）

**表名**: `session_commands`
**檔案**: `backend/internal/model/session_command.go`
**建表方式**: baseline（`baseline_schema_audit.go`）＋增量 `20260826_db_query_console`
（十一個結果事實欄、三條 CHECK、三個部分索引）

本表同時承載兩種來源：**文字終端會話重組出的指令列**與**查詢主控台的執行單位列**，
以 `result_status` 是否為空字串區分（空＝文字終端列）。兩者共用同一份保存期、
同一組稽核查詢與同一份匯出——分表會讓「這個人在這段時間做了什麼」變成一次 union。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `SessionID` | uint | `not null` | `session_id` | 所屬會話 ID |
| `UserID` | uint | `not null` | `user_id` | 用戶 ID（冗餘，跨會話搜尋免 JOIN） |
| `AssetID` | *uint | - | `asset_id` | 資產 ID（冗餘，手動連線可為 NULL）。阻斷路徑同樣填此欄；無資產時寫 NULL，不得以 0 代表無值 |
| `Command` | string | `type:text;not null` | `command` | 重組出的指令行。**`Degraded=true` 時恆為空字串**，由 CHECK 約束釘死（見下方約束段）——降級列不得回填任何自螢幕內容推測的文字 |
| `Seq` | int | `not null` | `seq` | 會話內執行順序（從 1 開始） |
| `ExecutedAt` | time.Time | `type:timestamptz;not null` | `executed_at` | 執行（Enter）時間 |
| `K8sPod` | string | `size:253` | `k8s_pod` | K8s 冗餘欄：當次選定 pod（跨會話搜尋免 JOIN sessions） |
| `K8sContainer` | string | `size:63` | `k8s_container` | K8s 冗餘欄：當次 container |
| `Degraded` | bool | `not null;default:false` | `degraded` | **該輪沒有可信的指令文字**。全螢幕重繪、alt-screen 標記區間、無回顯輸入等情形下，重組結果不可信，此時記一筆降級列而非靜默丟棄——後者可被主動觸發成「零紀錄」。為 true 時 `Command` 必為空 |
| `DegradeReason` | string | `size:64;not null;default:''` | `degrade_reason` | 降級原因機器碼。**兩個值域刻意不合併**：`Degraded=true` 時取 `Degrade*` 常數（無可信文字）；`Degraded=false` 且本欄非空時取 `Qualify*` 常數（**文字已入庫但可能不等於實際執行的指令**）。合併會使「`Degraded=false` ⇒ 文字可信」變成假話。值域見 `model/session_command.go`。`input_without_command` 為會話結束時的安全網：有實質輸入卻零紀錄時補一筆（2026-09-15 起）。`echo_incomplete_at_close` 為會話結束時該輪回顯未完成（已收到部分回顯、Enter 的回顯換行未抵達）：已回顯的前綴不寫入 `command`（2026-11-05 起） |

**查詢主控台的結果事實欄**（十一欄，由增量 migration `20260826_db_query_console` 加欄）。
**文字終端會話的列一律留在預設值**：`result_status = ''` 即「這不是主控台列」，
是本組欄位的唯一判別鍵（`event_id = ''` 同義，兩者恆一致）。
**本組欄位是唯一真相**——轉錄錄影是自同一事件派生的閱讀面，以 `event_id` 對應；
兩者不是原子寫入，衝突或缺件時一律以本組欄位為準。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `EventID` | string | `size:26;not null;default:''` | `event_id,omitempty` | 執行單位的穩定識別（ULID，26 字元 Crockford base32），在阻斷比對之前配發。同一個值出現於本列、即時訊息、轉錄的每一行、結果匯出 URL 與會話詳情錨點。文字終端列為空字串 |
| `TargetDatabase` | string | `size:128;not null;default:''` | `target_database,omitempty` | 送出當下的目標資料庫名（伺服器目錄回傳的原樣名稱） |
| `ResultStatus` | string | `size:16;not null;default:''` | `result_status,omitempty` | 執行單位終態，八個非空值（見下）。`running` 停在已結束的會話上＝結果未回填，**不得呈現為「執行中」** |
| `ResultReason` | string | `size:32;not null;default:''` | `result_reason,omitempty` | 終態的原因碼。狀態回答「結果是什麼」，原因碼回答「為什麼是這個狀態」——`cancelled` 與 `effect_unknown` 的差別全在原因碼上 |
| `ResultRows` | *int64 | - | `result_rows,omitempty` | 回傳的資料列數（跨結果集合計）；NULL＝不適用或未回填 |
| `RowsAffected` | *int64 | - | `rows_affected,omitempty` | 目標端回報的影響列數；NULL＝不適用或未回填 |
| `ResultSets` | *int32 | - | `result_sets,omitempty` | 本單位回傳的結果集數；NULL＝不適用或未回填 |
| `ErrorCode` | string | `size:64;not null;default:''` | `error_code,omitempty` | 目標端錯誤碼（SQLSTATE／MySQL errno／MSSQL number 的字串形態）。**只記碼不記訊息**：錯誤文本可能夾帶資料片段（唯一約束違反會回鍵值），而稽核列是長期保存的 |
| `DurationMS` | *int32 | - | `duration_ms,omitempty` | 送出到取得終態的耗時（毫秒）；NULL＝未回填 |
| `ResultTruncated` | bool | `not null;default:false` | `result_truncated` | 回傳結果因上限而截斷（列數、位元組或單欄值）。**是回傳上限不是查詢上限**——目標端仍可能已算完整個結果 |
| `TxStateAfter` | string | `size:8;not null;default:''` | `tx_state_after,omitempty` | 本單位執行後的交易態。取自逐單位本就會做的一次探詢，零額外往返；MySQL 恆為 `unknown`。稽核據此能判讀「這筆 `ok` 落在未提交的交易內」 |

**終態值域**（`result_status`，八個非空值；空字串是「非主控台列」的標記，不是一個狀態）:

| 值 | 語義 |
|---|---|
| `running` | 列已寫、結果尚未回填。唯一的非終態，也是唯一可被 UPDATE 轉出的狀態 |
| `ok` | 目標端回報全部完成、無錯誤。**不等於「已提交」**——單位落在使用者開啟的交易內時，最終命運由後續的 COMMIT／ROLLBACK／會話結束回滾決定，`tx_state_after` 是判讀依據 |
| `error` | 目標端回錯，且回錯前沒有任何語句完成 |
| `partial` | 同一單位內已回報至少一個語句完成後才回錯。已完成部分是否已提交取決於方言與使用者寫的交易結構，系統不推斷；正確的解讀是「不可假設沒有生效」 |
| `blocked` | 未送出目標端（阻斷規則命中，或比對器不可用而 fail-close） |
| `cancelled` | **確認未生效**：目標端確認取消，或根本未送出 |
| `timeout` | 逾時且目標端確認取消 |
| `effect_unknown` | 已送出，目標端既未回報完成也未確認取消。與停在 `running` 的差別是：這是伺服器**確知自己不知道**並寫了下來，那是回填失敗。**兩者皆不得讀成「未生效」** |

`tx_state_after` 值域：`none`／`active`／`failed`／`unknown`（＋空字串代表非主控台列）。
原因碼值域見 `model/session_command.go` 的 `Reason*` 常數。

**約束**:
- `session_commands_degraded_no_text` - `CHECK ((NOT degraded) OR (command = ''))`。
  把「降級列不得含推測的指令文字」從約定升格為 **DB 層不變式**——
   spec 的「降級紀錄 SHALL NOT 包含推測的指令文字」機器可見化。
- `session_commands_result_status_domain` - `CHECK (result_status IN ('', 'running', 'ok',
  'error', 'blocked', 'cancelled', 'timeout', 'partial', 'effect_unknown'))`
- `session_commands_tx_state_domain` - `CHECK (tx_state_after IN ('', 'none', 'active', 'failed', 'unknown'))`
- `session_commands_event_id_shape` - `CHECK (event_id = '' OR length(event_id) = 26)`

> 後三條由 `20260826_db_query_console` 建立。**為什麼要在 DB 層釘死**：
> 前兩條盯的是值域漂移（新增狀態卻沒同步介面與匯出），其症狀是稽核報表出現無人認得的狀態字串，
> 而那在應用層看不出來；第三條盯的是另一種形態——識別產生器改實作而長度變了，
> 但既有列與新列的定址方式（匯出 URL、轉錄行、錨點）都假設同一形狀。

**索引列表**（以 `pg_indexes.indexdef` 實測為準）:
- `idx_session_commands_session_seq` - `(session_id, seq)`，單會話指令流取序
- `idx_session_commands_user_id` - `(user_id)`，跨會話搜尋常用維度
- `idx_session_commands_user_executed` - `(user_id, executed_at)`，調查工作台人樞紐的指令類 keyset 查詢
- `idx_session_commands_asset_executed` - `(asset_id, executed_at)`，同上的資產樞紐側
- `idx_session_commands_event_id` - **部分唯一索引** `(event_id) WHERE event_id <> ''`。
  事件識別只有主控台列才有，文字終端列一律空字串；普通唯一索引會讓第二筆文字終端列就撞上唯一衝突。
  由 `20260826_db_query_console` 建立，非 baseline
- `idx_session_commands_result_status` - **部分索引** `(result_status) WHERE result_status <> ''`，
  同一條 migration
- `idx_session_commands_target_database` - **部分索引** `(target_database) WHERE target_database <> ''`，
  同一條 migration

**設計說明**:
- 文字終端列由 proxy tunnel tap client→guacd 的 Guacamole `key` instruction 重組而來；涵蓋所有文字終端協議（SSH、DB CLI、K8s exec，即 `IsTextTerminal()`）
- **查詢主控台列不經重組**：伺服器自己就是執行者，語句原文即使用者送出的位元組，故無降級形態。
  寫入順序為「先寫列、後執行、再回填終態」，寫入失敗即不執行——語句已對目標生效而沒有留痕，
  在該路徑沒有第二個真相來源可補
- 指令行為「重組自按鍵流」的盡力結果（可列印字元 + Enter 落行 + Backspace 修正），錄影回放仍是完整事實來源
- 無 FK 約束：寫入位於會話資料路徑（異步批次），避免外鍵檢查與級聯刪除影響會話可用性
- 不可變記錄：僅由 recorder 寫入，無更新/刪除 API
- **降級列與指令列共用 `Seq` 計數器**（`CommandStore` 單一發號來源），故兩者在
  `(session_id, seq)` 序上正確交錯——「第 3 輪降級、第 4 輪是真指令」即 seq 3 與 4，
  稽核視圖不需任何合併邏輯。分表會使 spec 主句「每一輪輸入 SHALL 產生一筆對應的
  稽核記錄」由一次 count 變成一個 join
- **佇列滿載丟列時 `seq` 留下斷號，斷號本身即證據**（`s.seq++` 在 select 之前），
  由 `command_degrade_record_test.go` 的守衛釘住

---

### 9. AlertRule（輸入指令／輸出敏感資料規則）

**表名**: `alert_rules`
**檔案**: `backend/internal/model/alert_rule.go`
**建表方式**: baseline（`baseline_schema_audit.go`）含 `action`／`severity` CHECK 與
`uniq_alert_rules_name` 唯一索引；`direction` 只由增量 migration `20260921_alert_rule_direction`
新增為 `varchar(10) NOT NULL DEFAULT 'input'`，並加 CHECK 限定 `input`／`output`，不改 baseline DDL。
**16 條內建規則的終態**分階段種入：baseline 的 `seedBuiltinAlertRules` 寫 12 條輸入規則
（ssh,k8s × 8、mysql,postgres,mssql × 3、redis × 1）；增量加欄後 `seedBuiltinAlertRulesForDirection(..., "output")` 寫兩條
輸出規則（卡號、私鑰標頭），兩條皆啟用、action=alert，適用 ssh,k8s,mysql,postgres,redis,mssql。
subject 增量再插入兩條 agent/input/block 規則。三段皆 `ON CONFLICT (name) DO NOTHING`，新裝與既有部署同終態，不依賴回填。
Down 會移除 direction 並遺失方向值；營運回退仍採升級前備份還原。
Schema 等價比對不涵蓋種子資料，16 條終態另由資料層測試核對。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Name` | string | `size:100;not null` | `name` | 規則名稱 |
| `Pattern` | string | `type:text;not null` | `pattern` | 比對 regex（API 入庫前以 `regexp.Compile` 驗證） |
| `SubjectKind` | string | `size:16;not null;default:all` | `subject_kind` | CHECK all／human／agent；建立省略 all、更新省略保留。兩條 agent/input/block 種子由 20260921_agent_subject_rules 插入，ON CONFLICT 保留管理員編輯 |
| `Direction` | string | `size:10;not null;default:input` | `direction` | `input`＝使用者指令、`output`＝目標輸出；未知值與 output+block 由 API 拒絕。既有列取 input 預設值 |
| `Severity` | string | `size:10;not null` | `severity` | 告警等級，CHECK 約束限定 `high`/`medium`/`low` |
| `Action` | string | `size:10;not null;default:alert` | `action` | `alert`=告警 / `block`=阻斷，CHECK 約束 |
| `Protocols` | string | `size:64;not null;default:''` | `protocols` | 逗號分隔適用協議（如 `ssh,k8s`、`mysql,postgres`）；空＝全協議。shell 與 SQL 規則語法不通用，依會話協議分流避免誤報 |
| `Enabled` | bool | `not null;default:true` | `enabled` | 停用規則不參與比對 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**設計說明**:
- 規則快取於 `audit.AlertMatcher` 單例（RWMutex 保護），輸入比對／阻斷只取 input；輸出 tap 在新會話啟動時取 output 規則快照，進行中會話沿用啟動時規則集。
- 種子規則：8 條 shell 規則（rm -rf、mkfs、dd of=/dev、chmod 777、chown -R root、shutdown/poweroff/reboot、iptables -F、curl/wget 管道執行，protocols 回填為 `ssh,k8s`）
  ＋ 4 條 DB 規則（DROP TABLE/DATABASE、TRUNCATE、GRANT ALL 限 `mysql,postgres,mssql`；FLUSHALL/FLUSHDB 限 `redis`），另加兩條輸出面規則。
- Go regexp 為 RE2 線性時間實作，無災難性回溯風險

---

### 10. CommandAlert（危險指令告警記錄）

**表名**: `command_alerts`
**檔案**: `backend/internal/model/command_alert.go`
**建表方式**: baseline（`baseline_schema_audit.go`），含 `severity`／`kind`／`kind↔rule_id` 三條 CHECK。
`command_alerts_kind_check` 的值域由增量 migration `20260826_source_ip_forensics` 重建擴充
（`DROP CONSTRAINT` → `ADD CONSTRAINT ... CHECK (kind IN ('rule','audit_degraded','new_source_ip'))`，**約束名不變**；其後 `20260922_agent_breaker_alert` 加 `agent_breaker_tripped`、`migration_sensitive_reveal_alert` 加 `sensitive_reveal`、`20261018_system_security_alerts` 加 `system_security`，同法重建；後者另重建 `command_alerts_session_ref`，讓系統安全告警也可不帶會話）。
**刻意不設外鍵**：`rule_id`／`session_id` 是觸發當下的快照冗餘，規則改名或刪除不得破壞歷史告警

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `RuleID` | *uint | - | `rule_id,omitempty` | 命中規則 ID。**指標型且 DB 為 nullable**：`kind='audit_degraded'` 的告警沒有規則可指，值型會把「無規則」寫成 0 |
| `RuleName` | string | `size:100;not null` | `rule_name` | 規則名稱快照（冗餘，免 JOIN）。**降級類填機器碼**（該類無規則名可快照，同 `alert_notifier` 的 `testRuleName` 慣例） |
| `Kind` | string | `size:20;not null` | `kind` | 告警來源類別，現行值域六值：`rule`（規則比對／阻斷）／`audit_degraded`（指令稽核降級）／`new_source_ip`（帳號首次自某來源位址建線）／`agent_breaker_tripped`（agent 熔斷跳閘）／`sensitive_reveal`（解密調閱機敏原文，政策 `alert_on_sensitive_reveal` 開啟時）／`system_security`（系統安全告警，明細在 `system_alert_details`，見第 68 節）。CHECK 限定值域（`command_alerts_kind_check`，由 `20260826_source_ip_forensics` 重建擴充），另有 CHECK 釘住 `(kind='rule') = (rule_id IS NOT NULL)`——故 `rule` 以外五類的 `rule_id` 必為 NULL。**存在的理由是規格不變式不該掛在可 CRUD 的資料列上**——降級訊號若借一條內建規則承載，管理員停用該規則即可靜默關掉它；新來源位址告警同理 |
| `ReasonCode` | string | `size:64;not null` | `reason_code` | 非規則類告警的機器碼（現行值域：`audit_degraded_span`／`new_source_ip_session`／`RULE_AGENT_BREAKER_TRIPPED`／`sensitive_reveal`，以及系統安全告警的類型鍵（與 `rule_name`、`system_alert_details.alert_type` 同值），見 `model/command_alert.go` 的 `AlertReason*`／`AlertKind*` 常數）；輸入規則類為空字串；輸出規則類為 `o1:<base36 count>`，只存命中次數、不存原文或位移 |
| `SessionID` | uint | `not null` | `session_id` | 所屬會話 ID |
| `UserID` | uint | `not null` | `user_id` | 用戶 ID（冗餘） |
| `AssetID` | *uint | - | `asset_id` | 資產 ID（冗餘，手動連線可為 NULL） |
| `Command` | string | `type:text;not null` | `command` | 觸發告警的指令原文 |
| `Severity` | string | `size:10;not null` | `severity` | 告警等級快照，CHECK 約束限定 `high`/`medium`/`low` |
| `Blocked` | bool | `not null;default:false` | `blocked` | 觸發當下規則是否為阻斷型。 |
| `TriggeredAt` | time.Time | `type:timestamptz;not null` | `triggered_at` | 觸發時間（取指令執行時間） |
| `ReviewedBy` | *uint | - | `reviewed_by,omitempty` | 審閱者 ID（NULL＝未審閱）。 |
| `ReviewedAt` | *time.Time | - | `reviewed_at,omitempty` | 審閱時間；`reviewed_at IS NULL` 即「未審閱」（`unreviewed` 篩選與部分索引據此） |
| `Disposition` | string | `size:20;not null` | `disposition` | 處置分類：`pending`（預設/未審閱）/`benign`（誤報無害）/`escalated`（升級處理），DB 層 `DEFAULT 'pending'` |
| `Note` | string | `type:text;not null` | `note` | 審閱備註（DB 層 `DEFAULT ''`） |

**索引列表**（以 `pg_indexes.indexdef` 實測為準）:
- `idx_command_alerts_triggered_at` - `(triggered_at DESC)`，告警列表預設按時間倒序
- `idx_command_alerts_severity` - `(severity)`，常用過濾維度
- `idx_command_alerts_unreviewed` - `(triggered_at DESC) WHERE reviewed_at IS NULL`，部分索引加速每日未審閱走查
- `idx_command_alerts_user_triggered` - `(user_id, triggered_at)`，調查工作台人樞紐的告警類 keyset 查詢
- `idx_command_alerts_asset_triggered` - `(asset_id, triggered_at)`，同上的資產樞紐側

**設計說明**:
- **四條寫入路徑、單一落地面**（第三條是下一則的降級告警，第四條是再下一則的新來源位址告警）：比對路徑（`proxy.CommandRecorder` writeLoop 在指令批次 flush 成功後比對）與阻斷路徑（`sshproxy` 的 `commandBlocker`，指令送往目標前攔下）皆經 `internal/modules/audit/alert_sink.go` 的落地面寫入，該處同時做「入庫 → 通知推送 → syslog 離機轉發」。**修復前阻斷路徑直寫本表且不做 syslog tee**，導致「實際被阻斷的危險指令」這一類最高價值證據只存在本機一份。兩路徑的錯誤處置皆為「僅 log、不影響指令入庫與會話」（無可回滾的業務交易）
- **第三條寫入路徑：指令稽核降級的專用發射器**。由 `sshproxy` 的 `CommandStore` 在指令批次 flush 成功後、規則比對之後呼叫，落地經同一個 `AlertSink`（故通知與 syslog tee 自動接上）。
  **不走規則表**是刻意的：規則是可 CRUD 停用／刪除的營運物件，把規格要求的安全訊號掛上去等於交出「管理員一鍵靜默」的開關；且內建規則數有硬斷言，還得為它填一個永不匹配的 pattern＝在機器欄裡寫謊。
  該類的 `kind='audit_degraded'`、`rule_id IS NULL`、`command=''`（降級的定義就是沒有可信的指令文字）、`severity='medium'`。
  **以 span 為單位，一段連續降級只發一筆**：真 vim 一次編輯產生數十筆降級列，逐列告警＝告警疲勞。
  **刻意沒有「超過門檻升級為 high」的第二筆**——正常的全螢幕程式（vim／nano）與偽標記攻擊，其 span 在時長與輪數上不可分（攻擊側只要令對端停止回顯，就與真 vim 同形），填一個看起來能分的門檻是編造判準
- **第四條寫入路徑：新來源位址告警**（`kind='new_source_ip'`、`reason_code='new_source_ip_session'`、
  `rule_id IS NULL`、`command=''`、`severity='medium'`）。由 `internal/modules/audit/source_ip_baseline.go`
  的 `ObserveSession` 在**同一個交易內**寫入（`RecordAlertInTx`）：基準表 `user_source_ips` 的
  `first_session_id` 條件更新決出單一勝者，只有勝者那一筆交易寫告警列——並發同址首連線因此恰好一筆。
  推送與 syslog tee 在**提交之後**才做（`PublishCommitted`），入庫失敗即不發幽靈告警。
  同樣不走規則表，理由與降級告警同：規則可被停用即可靜默關掉安全訊號。
- **降級列不進規則比對**：`session_commands.degraded` 為真的列在 `MatchAndStore` 迴圈首即跳過。內建規則不會命中空字串，但使用者可自建 `.*` 規則，屆時每筆降級列都會生出一筆 `command=''` 的告警——那是把「這一輪無法還原」呈現成「使用者執行了一條空指令」，即另一種捏造
- 批次告警為單次 INSERT（`RecordAlerts`），不得拆成 N 次
- `rule_name`/`severity`/`blocked` 為觸發當下快照：規則之後改名、改級、改 action 或刪除不影響歷史告警可讀性
- `blocked` 取代原先寫入 `rule_name` 的「（已阻斷）」後綴散文：阻斷事實改以布林欄結構化承載，`rule_name` 自此為純淨規則名；出站 webhook payload 帶 `blocked`，Slack 由伺服端翻譯目錄依通道語系渲染標示
- 無 FK 約束：與 `session_commands` 同取向，寫入位於會話資料路徑旁，避免外鍵檢查影響可用性
- 審閱處置（PCI 10.4.1）：**兩條寫入路徑皆**顯式設 `disposition=pending`（阻斷路徑漏設此欄時 DB 收到空字串，審閱清單的「未審閱」篩選就會漏掉阻斷告警）；
  審閱冪等，重覆審閱同一告警更新處置並刷新 `reviewed_at`。struct 不用 gorm `default` tag（避免 GORM Create 對零值欄位改走 RETURNING 讀回，破壞既有 sqlmock 期望），NOT NULL DEFAULT 由 baseline 的建表語句設

---

### 11. NotificationChannel（告警通知通道）

**表名**: `notification_channels`
**檔案**: `backend/internal/model/notification_channel.go`
**建表方式**: baseline（`baseline_schema_platform.go`），含 `type` 與
`language`（三語）兩條 CHECK；`min_severity` 與其 CHECK `notification_channels_min_severity_check`
由增量 migration `20260929_notification_channel_min_severity` 加入；`20261120_notification_delivery_layer` 把 `type` 的 CHECK 改為
`webhook`／`slack`／`slack_app`，並加入 `target`、`destination_changed_at`、`destination_version`、`abandon_notified_at`；`20261121_targeted_notification` 加入
`direct_message_enabled`、`dm_issue_notified_at`、CHECK `notification_channels_direct_message_type_check` 與部分唯一索引 `idx_notification_channels_direct_message`

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Name` | string | `size:100;not null` | `name` | 通道名稱 |
| `Type` | string | `size:20;not null;default:webhook` | `type` | 通道類型，CHECK 約束限 `webhook`/`slack`/`slack_app`，與程式的型別登錄一致 |
| `URL` | string | `type:text;not null` | `url` | 端點，僅允許 http/https；`slack_app` 為 Slack Web API 的基底網址（預設 `https://slack.com/api`）。信封加密 |
| `Secret` | string | `type:text` | `-` | webhook 的 HMAC-SHA256 簽名密鑰（`X-OT-Signature`，空字串=不簽名），或 `slack_app` 的機器人 token（必填）；`slack` 恆為空。信封加密 |
| `Enabled` | bool | `not null;default:true` | `enabled` | 啟用狀態 |
| `Language` | string | `size:8;not null;default:zh-TW` | `language` | per-channel 語系，CHECK 約束限 `zh-TW`/`en-US`/`ja-JP`。 |
| `MinSeverity` | string | `size:10;not null;default:low` | `min_severity` | 推送門檻（最低推送等級），CHECK 約束限 `low`/`medium`/`high`；`low`＝全部告警（預設）、`medium`＝中、高等級、`high`＝只有高等級 |
| `Target` | string | `size:64;not null;default:''` | `target` | `slack_app` 的頻道識別碼（1 到 64 個英數字，明文、非秘密）；其他類型為空字串 |
| `DestinationChangedAt` | *time.Time | - | `destination_changed_at` | 目的地最後變更時間：網址、秘密、目標、類型任一變更時於同一交易設為當下；升級後沒變過為 NULL。通道列表的送達狀況只統計之後建立的投遞 |
| `DestinationVersion` | int | `type:integer;not null;default:0` | `destination_version` | 目的地版本，與 `DestinationChangedAt` 同時遞增；帶快照的待投遞紀錄記下產生當下的值（`dest_version`） |
| `AbandonNotifiedAt` | *time.Time | - | `-` | 最近一次產生「通知投遞已放棄」的時刻（同一通道 24 小時一則，以條件更新判斷） |
| `DirectMessageEnabled` | bool | `not null;default:false` | `direct_message_enabled` | 對個人派送：需要處理的通知另以私訊送給該處理的人。CHECK 限 `slack_app` 才可為真；部分唯一索引 `((1)) WHERE direct_message_enabled` 使至多一個通道為真 |
| `DMIssueNotifiedAt` | *time.Time | - | `-` | 最近一次產生「個人訊息未能送達」系統事件的時刻（同一通道 24 小時一則，以條件更新判斷；不與 `abandon_notified_at` 共用） |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**設計說明**:
- secret 存明文：通道整組 admin only 且需原文計算 HMAC 簽名無法雜湊；與資產憑證不同（憑證有 AES 加密），首版信任 DB 邊界（其後 改為 `url`/`secret` 信封加密落庫）
- `language` 語義：Create 未給＝預設 `zh-TW`；Update **省略＝保留舊值**，顯式空字串或白名單外值一律拒（API 層 `VALIDATION_CHANNEL_LANGUAGE`＋DB CHECK 雙層，同 `type` 欄慣例）。只影響 Slack 通道的伺服端組字語言（`internal/notifycat` 渲染，Slack 兩型），webhook 本文不隨語系改變
- `min_severity` 語義：Create 未給＝預設 `low`；Update **省略＝保留舊值**（列表的啟用開關只送 name、type、enabled），顯式空字串或白名單外值一律拒（`VALIDATION_CHANNEL_MIN_SEVERITY`＋DB CHECK）。指令告警在分派時、系統安全告警在產生交易內判斷：等級不低於門檻才分派，等級為空或不在三值內照送；告警分級調整、通道變更時本通道可讀的前後快照、系統事件與測試發送不受影響，告警的入庫與 syslog 轉發與門檻無關。門檻實際改變時併入通道變更稽核列，details 帶 `changes[]{field,old,new}`。沒有「全部不推送」的值——要完全不收請停用通道

---

### 12. ClipboardEvent（剪貼簿稽核）

**表名**: `clipboard_events`
**檔案**: `backend/internal/model/clipboard_event.go`
**建表方式**: baseline（`baseline_schema_audit.go`），含 `idx_clipboard_events_session_id`；
無 `deleted_at` 欄、無外鍵

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `SessionID` | uint | `index;not null` | `session_id` | 所屬會話 ID |
| `Direction` | string | `size:8;not null` | `direction` | `send`=入遠端 / `recv`=回拷 |
| `ContentEnc` | string | `type:text` | `-` | 剪貼簿內容的**信封加密密文**（`enc:a1` 格式；AAD 綁 `clipboard_events\|content_enc`，登記於 `envelopeMigrationTargets` 與 `cipher_refs.go`）。**明文欄已移除**；`json:"-"` 不外露，內容僅經單筆調閱端點（逐筆留痕）與證據包（匯出留痕）解密取得。缺口紀錄（`content_status=failed`）此欄恆為空字串 |
| `ContentLength` | int | `not null` | `content_length` | 明文**位元組**長度（與 64KB tap 截斷上限同單位）；長度是事實非機密，供列表與匯出陳述使用 |
| `ContentStatus` | string | `size:16;not null` | `content_status` | 內容狀態：`available`＝已加密落庫可解密調閱／`failed`＝加密失敗的缺口紀錄（事實齊、內容缺）。**明確欄位，不以密文為空或長度為零推斷** |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |

**設計說明**:
- RDP/VNC 剪貼簿內容留存，無軟刪除、無更新路徑。
- **內容以信封加密落庫**：明文 `content` 欄移除，改存
  `content_enc`（密文）＋`content_length`（事實）＋`content_status`（可調閱／缺口）。加密失敗時
  不以明文落庫、不中斷會話、亦不整筆丟棄，改留缺口紀錄（`content_status=failed`、內容欄空），
  使「此類永不清除、空白即無事件」的誠實宣稱不被靜默缺口打破。
- 既有資料庫的 `content`→`content_enc` 轉換（加欄→逐筆加密回填→刪 `content`）需要 codec，
  走 **post-unseal 佇列**（非增量 versioned migration），以「`content` 欄是否存在」判冪等，
  整段包在單一交易內，回填失敗即 rollback、不刪欄（fail-close）。

---

### 13. AssetHostKey（SSH Host Key 記錄）

**表名**: `asset_host_keys`
**檔案**: `backend/internal/model/host_key.go`
**建表方式**: baseline（`baseline_schema_asset.go`），含 `idx_asset_host_keys_asset_id`＝`UNIQUE (asset_id)`；`host`、`port`、`reset_pending` 三欄與 `idx_asset_host_keys_address` 由增量 `20261019_asset_host_key_address` 加入並回填既有列的位址；`trust_generation` 由增量 `20261027_credential_host_identity` 加入（`bigint NOT NULL DEFAULT 1`，既有列為 1）
——TOFU 的「一資產至多一筆已信任指紋」即由這條唯一索引承載

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `AssetID` | uint | `uniqueIndex;not null` | `asset_id` | 資產 ID（每資產一筆） |
| `Algorithm` | string | `size:64;not null` | `algorithm` | 金鑰演算法 |
| `Fingerprint` | string | `size:128;not null` | `fingerprint` | `SHA256:xxx` 格式指紋 |
| `PublicKey` | string | `type:text;not null` | `-` | base64 公鑰本體（不外露） |
| `Host` | string | `size:255;not null;default:''` | `-` | 記錄當時的撥號主機（正規化；推不出者留空） |
| `Port` | int | `not null;default:0` | `-` | 記錄當時的撥號埠 |
| `ResetPending` | bool | `not null;default:false` | `-` | 本資產「重置待記錄」標記：下次連線不比對、直接記錄當次指紋並清除 |
| `TrustGeneration` | int64 | `not null;default:1` | `-` | 主機信任世代：新建列為 1；採用觀察指紋、生效的重置、重置後首次連線記錄到另一把金鑰三條路徑，由應用程式在寫入該列的同一交易以欄位運算加 1。增量 `20261027_credential_host_identity` |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**索引**: `idx_asset_host_keys_address`（`host`, `port`），供同位址沿用查詢。

**設計說明**:
- TOFU：首連記錄。之後指紋不符時依路徑處置：終端、檔案傳輸與連線測試照常建立並留痕告警，改密與輪替拒絕撥號；記錄維持原指紋，直到超級管理者採用一個觀察到的指紋（寫入本表、清除第 13a 節的觀察列）或重置後由下一次連線重新記錄
- 記錄帶撥號位址；資產刪除後記錄保留，同位址新資產沿用其指紋比對，位址從未有過記錄才首次信任
- 重置只標記待記錄、不刪列；重置與採用都在同一交易產生 `host_key_record_changed` 系統安全告警
- **信任世代的推進規則**：世代只由新版服務推進，共三條路徑：採用觀察指紋（指紋或演算法與自身列不同時才加 1）、生效的重置（旗標由否變是時加 1；已在待記錄狀態的重複重置不再加）、重置後首次連線記錄到另一把金鑰（與原記錄不同時才加 1），三條路徑都在改寫該列的同一交易內以 `trust_generation + 1` 欄位運算完成。資料庫層不建觸發器也不做預設運算，因此不經新版服務的寫入（例如直接改表）不會推進世代；這是已知的邊界，不是保證。世代與列 ID 併用比較：刪列重建後世代從 1 起，列 ID 已不同

---

### 13a. AssetHostKeyMismatch（主機金鑰不符觀察紀錄）

**表名**: `asset_host_key_mismatches`
**檔案**: `backend/internal/model/host_key.go`
**建表方式**: 增量 `20261025_host_key_mismatch`（建表＋唯一索引 `idx_asset_host_key_mismatches_asset_fp`＝`UNIQUE (asset_id, observed_fingerprint)`），不回填

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `AssetID` | uint | `not null;uniqueIndex(…,priority:1)` | `asset_id` | 資產 ID（不建外鍵；資產刪除時保留，與指紋記錄一致） |
| `Host` | string | `size:255;not null;default:''` | `-` | 觀察當時的撥號主機（正規化） |
| `Port` | int | `not null;default:0` | `-` | 觀察當時的撥號埠 |
| `RecordedFingerprint` | string | `size:128;not null` | `-` | 比對所用記錄的指紋（自身或同位址記錄） |
| `ObservedAlgorithm` | string | `size:64;not null` | `algorithm` | 目標出示的金鑰演算法 |
| `ObservedFingerprint` | string | `size:128;not null;uniqueIndex(…,priority:2)` | `fingerprint` | 目標出示的指紋（`SHA256:xxx`） |
| `ObservedPublicKey` | string | `type:text;not null` | `-` | 出示的公鑰本體（base64；採用時寫成完整記錄，檢視不外露） |
| `FirstSeenAt` | time.Time | `not null` | `first_seen_at` | 此指紋第一次出現 |
| `LastSeenAt` | time.Time | `not null` | `last_seen_at` | 最近一次出現 |
| `FirstAllowedAt` | *time.Time | - | `-` | 主機金鑰檢查第一次允許互動連線繼續進入 SSH 認證流程的時刻；不代表認證資料已送出或連線已成功（那由同關聯識別的 `host_key_cred_sent` 審計記錄）。尚無互動放行紀錄時為空 |
| `SeenCount` | int | `not null;default:1` | `seen_count` | 出現次數（每次不符連線累計） |

**設計說明**:
- 鍵是（資產、出示指紋）：同一指紋再出現只累計次數與最近時間；筆數上限為資產數乘以未確認的不同指紋數，不隨連線次數成長，不另立保留政策
- 與不符審計、`host_key_mismatch` 系統安全告警同交易寫入，在送出憑證之前；寫入失敗整筆回滾、連線中止
- 超級管理者採用其中一筆或重置後重新記錄時，同交易刪除該資產全部觀察列

---

### 14. Snippet（命令片段）

**表名**: `snippets`
**檔案**: `backend/internal/model/snippet.go`
**建表方式**: baseline（`baseline_schema_asset.go`），含 `idx_snippets_user_id`；
無 `deleted_at` 欄、無唯一索引（同一使用者可有同名片段）、無外鍵

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `UserID` | uint | `index;not null` | `user_id` | 擁有者（user-scoped） |
| `Name` | string | `size:128;not null` | `name` | 片段名稱 |
| `Content` | string | `size:4096;not null` | `content` | 片段內容 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**設計說明**:
-：內容僅作為文字注入終端輸入，不直接執行

---

### 15. ChangeSecretPlan（改密計劃）

**表名**: `change_secret_plans`
**檔案**: `backend/internal/model/change_secret.go`
**建表方式**: baseline（`baseline_schema_asset.go`），含 `idx_change_secret_plans_name`＝`UNIQUE (name)`
（**非** partial：本表無 `deleted_at`，計劃為硬刪）；增量 `20260906_credential_library` 加
`target_kind`／`target_credential_id` 兩欄

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Name` | string | `size:128;not null;uniqueIndex` | `name` | 計劃名稱 |
| `AssetIDs` | string | `type:text;not null` | `asset_ids` | 目標資產集合，JSON 陣列字串（如 `"[1,3]"`） |
| `Accounts` | string | `type:text` | `accounts` | 帳號範圍，JSON 字串陣列；`["@ALL"]`＝該資產全部帳號，否則為 username 明列集合。空值一律讀成 `@ALL`（回歸安全方向） |
| `Cron` | string | `size:64` | `cron` | 排程（空值＝僅手動觸發） |
| `Enabled` | bool | `default:true` | `enabled` | 啟用狀態 |
| `SecretType` | string | `size:16;default:password` | `secret_type` | 秘密類型（`password`／`ssh_key`） |
| `KeyStrategy` | string | `size:16;default:append_replace` | `key_strategy` | SSH 金鑰輪替策略（`append_replace`／`exclusive`）；僅 `SecretType=ssh_key` 時有意義 |
| `PasswordLength` | int | `default:16` | `password_length` | 產生密碼長度（邊界 12–64） |
| `PasswordIncludeSymbol` | bool | `default:true` | `password_include_symbol` | 是否含符號 |
| `PasswordExcludeAmbiguous` | bool | `default:true` | `password_exclude_ambiguous` | 是否排除易混淆字元 |
| `MaxAgeDays` | int | `not null;default:0` | `max_age_days` | 憑證最長使用天數的計劃層覆蓋（天）：0＝沿用全域政策鍵 `asset_secret_max_age_days`，大於 0 即覆蓋，值域與該鍵相同（1–3650），越界於儲存時被拒。**只影響輪替證據報告的適用天數計算**，不改變計劃的執行時機或改密行為。由增量 `20260903_rotation_evidence_report` 加欄 |
| `TargetKind` | string | `size:16;not null;default:account` | `target_kind` | 目標種類：`account`＝資產集 × 帳號範圍（既有語義）；`credential`＝一筆憑證的全部掛載，走整組輪替。存量列由 migration 以 default 回填為 `account`，即其實際語義。由增量 `20260906_credential_library` 加欄 |
| `TargetCredentialID` | *uint | - | `target_credential_id` | `TargetKind=credential` 時的目標憑證（`credentials.id`）；其餘種類為 NULL。同上增量 |
| `AuthorizationID` | *uint | - | `authorization_id` | 目前生效的發起者授權脈絡（`credential_job_authorizations.id`）；NULL＝沒有可指認的發起者。增量 `20261022_credential_job_authorization` |
| `AuthorizationState` | string | `size:24;not null;default:''` | `authorization_state` | 空＝尚未標記待重新授權（不保證 `authorization_id` 非 NULL：升級只回填啟用且有排程的計畫）；`needs_reauthorization`＝升級時查不到可歸屬者，或還原後世代不符被排程發現而暫停（排程不執行，cron 與 enabled 保留）；`needs_reconfirmation`＝憑證目標計畫的該次發起者（排程為計畫發起者，手動執行為點擊者）只經節點範圍持有憑證改密，而該憑證當下掛載的範圍外部分超出該版掛載上界（`credential_job_authorizations.target_mount_bound`，空＝空集合）而暫停，停止原因碼 `CHANGE_SECRET_SCOPE_BOUND_EXCEEDED`（排程不執行，cron 與 enabled 保留）；手動執行時只在計畫發起者的憑證改密沒有全系統來源時轉入，否則只拒絕該次執行、此欄不變。兩種暫停都在儲存新版時清空 |
| `Revision` | int | `not null;default:1` | `revision` | 授權脈絡修訂號，每次儲存計畫遞增 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**設計說明**:
- 密碼策略為 **per-plan**，不進全域安全政策鍵——那域管的是平台使用者密碼。
  大小寫與數字恆為必要字類、shell 敏感字元與控制字元為系統級硬排除，皆不開放設定。
- **目標種類不另造排程器**：`cron`、`Enabled`、`MaxAgeDays` 與密碼策略全部沿用，
  `TargetKind` 只決定「要改的是哪一組東西」。
- **以帳號為目標的計劃不得命中共用憑證的成員**：只改其中一員會讓同組其餘主機失去可用秘密，
  自動擴張到其餘掛載則是去改操作者沒有選取的機器。儲存時掃描選取範圍，命中即整筆拒絕；
  執行時再判一次，仍命中的目標記 `skipped`。

---

### 16. ChangeSecretRecord（改密執行記錄）

**表名**: `change_secret_records`
**檔案**: `backend/internal/model/change_secret.go`
**建表方式**: baseline（`baseline_schema_asset.go`），含 `plan_id`／`asset_id`／`account_id` 三條一般索引；
增量 `20260905_account_batch_rotation` 加 `batch_id` 欄與 `idx_change_secret_records_batch_id` 索引；
增量 `20260906_credential_library` 加 `credential_id`／`credential_name`／`target_version_id` 三個快照欄；
增量 `20261102_db_account_rotation` 加 `transport_risk` 欄。
無唯一索引、無外鍵、無 `deleted_at`（`account_username` 與 `account_id` 並存，記錄執行當下的帳號名）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `PlanID` | uint | `index;not null` | `plan_id` | 所屬計劃 ID；`0`＝來自批次改密（此時 `batch_id` 非 0） |
| `BatchID` | uint | `index;not null;default:0` | `batch_id` | 來源批次 ID；`0`＝來自計劃。存量列由 migration 以 default 回填為 0，即其實際語義 |
| `AssetID` | uint | `index;not null` | `asset_id` | 目標資產 ID |
| `AccountID` | uint | `index` | `account_id` | 執行時釘住的帳號；`0`＝尚未解析到帳號即失敗（如資產無帳號） |
| `AccountUsername` | string | `size:100` | `account_username` | 執行當下的帳號名快照 |
| `CredentialID` | uint | `not null;default:0` | `credential_id` | 執行當下該掛載引用的憑證；`0`＝尚未解析到憑證即失敗 |
| `CredentialName` | string | `size:128` | `credential_name` | 執行當下的憑證顯示名快照（共用＝落庫名稱；專用＝「資產名 / 帳號名」計算值） |
| `TargetVersionID` | uint | `not null;default:0` | `target_version_id` | 本次要就位的密文版本；`0`＝尚未產生 |
| `SecretType` | string | `size:16` | `secret_type` | 秘密類型（`password`／`ssh_key`） |
| `Status` | string | `size:16;not null` | `status` | 執行狀態 |
| `Error` | string | `size:512` | `error` | 錯誤訊息（機器碼） |
| `TransportRisk` | string | `size:32;not null;default:''` | `transport_risk` | 該筆處理以任何秘密對目標建立過連線時，依建立連線當下的資產設定判定的傳輸風險：空字串＝未連過目標（跳過、本地前置失敗）或連線已加密；`db_rotation_unencrypted`＝資料庫改密通道以未加密連線進行。升級前的紀錄為空字串，不回填。增量 `20261102_db_account_rotation` |
| `ExecutedAt` | time.Time | - | `executed_at` | 執行時間 |

**狀態常數**:
```go
const (
    ChangeSecretSuccess = "success"
    // 遠端確定未變更（指令跑完但非零退出）：帳號憑證原樣、候選已清
    ChangeSecretFailed = "failed"
    // 遠端狀態不可知（連線中斷／逾時／驗證失敗）：帳號憑證維持舊值、
    // 候選保留待系統重試
    ChangeSecretUnverified = "unverified"
    ChangeSecretSkipped    = "skipped"
)
```

**設計說明**:
- 不存任何密碼
- `AccountID` ＋ `AccountUsername` 雙快照沿 session 的不可否認性慣例——帳號可能隨後
  改名或刪除，只留 ID 則事後回答不了「當時改的是哪個帳號」
- **憑證三欄同樣是快照**：帳號快照回答不了「當時動的是哪一組秘密」——拆分收斂後掛載會改指
  另一筆憑證，事後回頭 join 讀到的是現況而不是當時

---

### 16b. ChangeSecretCandidate（未驗證候選憑證）

**表名**: `change_secret_candidates`
**檔案**: `backend/internal/model/change_secret.go`
**建表方式**: baseline（`baseline_schema_asset.go`），含 `idx_change_secret_candidates_account_id`＝`UNIQUE (account_id)`
——「一帳號至多一筆未驗證候選」即由這條唯一索引承載（**非** partial：本表無 `deleted_at`）；
另有 `asset_id`／`abandoned`／`next_attempt_at` 三條一般索引（重試排程掃描依賴之）；無外鍵。
增量 `20260906_credential_library` 加 `credential_id`／`credential_name`／`target_version_id` 三個快照欄；
增量 `20260906_credential_library_contract` 卸下 `shared_group`；
增量 `20261027_credential_host_identity` 加主機身分綁定八欄（見欄位表末段）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `AccountID` | uint | `uniqueIndex;not null` | `account_id` | 所屬資產帳號；唯一——同一帳號不疊加第二個未知狀態 |
| `AssetID` | uint | `index;not null` | `asset_id` | 目標資產 |
| `PlanID` | uint | - | `plan_id` | 來源改密計劃（0＝手動觸發或來自批次） |
| `BatchID` | uint | `not null;default:0` | `batch_id` | 來源批次（0＝來自計劃或手動觸發）；增量 `20260905_account_batch_rotation` |
| `CredentialID` | uint | `not null;default:0` | `credential_id` | 這把候選秘密要落到哪一筆憑證；`0`＝來自單帳號路徑。放在候選上而非回查批次或輪替：重試轉正時來源可能早已結束 |
| `CredentialName` | string | `size:128` | `credential_name` | 憑證顯示名快照 |
| `TargetVersionID` | uint | `not null;default:0` | `target_version_id` | 轉正後要就位的密文版本；`0`＝來自單帳號路徑 |
| `AccountUsername` | string | `size:100` | `account_username` | 執行當下的帳號名快照 |
| `SecretType` | string | `size:16;not null` | `secret_type` | 秘密類型（`password`／SSH 金鑰） |
| `PasswordEnc` | string | `type:text` | `-` | 候選密碼（信封加密），**絕不出站** |
| `PrivateKeyEnc` | string | `type:text` | `-` | 候選 SSH 私鑰（信封加密），同上 |
| `PublicKey` | string | `type:text` | `public_key` | 新公鑰的 authorized_keys 行（公鑰非機密，明文保存供刪舊／還原比對） |
| `PreviousPublicKey` | string | `type:text` | `previous_public_key` | 本系統先前推送的公鑰行；空值＝無舊行可刪 |
| `Applied` | bool | `default:false` | `applied` | 遠端變更指令已回報成功；false＝遠端狀態不可知（下達中被中斷） |
| `Abandoned` | bool | `default:false;index` | `abandoned` | 超過重試期限：停止重試並告警。**列不自動刪除** |
| `AttemptCount` | int | `default:0` | `attempt_count` | 重試次數 |
| `LastAttemptAt` | time.Time | - | `last_attempt_at` | 最後嘗試時間 |
| `NextAttemptAt` | time.Time | `index` | `next_attempt_at` | 下次嘗試時間（排程掃描鍵） |
| `LastError` | string | `size:512` | `last_error` | 最後錯誤 |
| `RecoveryAlertedAt` | *time.Time | - | `-` | 首次進入失權後有限驗證、發出告警的時刻；NULL＝尚未發過。增量 `20261023_credential_recovery_alert` |
| `HostKeyBinding` | string | `size:16;not null;default:'legacy'` | `-` | 主機身分綁定狀態：`legacy`（升級前建立，沒有歷史身分）、`pending`（新版建立，尚未完成任何金鑰交換）、`bound`（已綁定）。新版建立的列為 `pending`；既有列因欄位預設而為 `legacy`。增量 `20261027_credential_host_identity` |
| `HostKeyTransport` | string | `size:16;not null;default:''` | `-` | 綁定當時的傳輸種類：`ssh`、`winrm`；`bound` 之前為空字串 |
| `HostKeyRecordID` | uint | `not null;default:0` | `-` | 綁定當時 `asset_host_keys` 自身列的 ID；`bound` 之前、以及 `winrm` 為 0 |
| `HostKeyAlgorithm` | string | `size:64;not null;default:''` | `-` | 綁定當時的主機金鑰演算法 |
| `HostKeyFingerprint` | string | `size:128;not null;default:''` | `-` | 綁定當時的主機金鑰指紋 |
| `HostKeyGeneration` | int64 | `not null;default:0` | `-` | 綁定當時 `asset_host_keys.trust_generation` 的值 |
| `HostKeyBoundAt` | *time.Time | - | `-` | 綁定時刻；`bound` 之前為 NULL |
| `HostIdentityAlertedKey` | *string | `size:64` | `-` | 已為哪個「身分狀態」寫過停止審計並通知的去重鍵；NULL＝從未寫過。去重鍵與審計在同一交易內推進 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**設計說明**:
- 秘密於**動遠端之前**落庫：後端在「已下達改密、尚未驗證」的窗口被砍時，
  候選若只在記憶體即永久遺失，帳號直接鎖死。
- 候選列的存在**即代表**該掛載的秘密處於「未驗證」狀態，不另設會與之漂移的狀態欄位。
- **主機身分綁定**：新版建立的候選為 `pending`；背景派送在首次金鑰交換、送出任何認證之前，於主機金鑰信任鎖內的短交易重讀自身列，確認它仍等於本次握手的金鑰，再以條件式更新（僅 `host_key_binding = 'pending'` 的列）寫成 `bound` 並一併寫入傳輸、記錄 ID、演算法、指紋、世代與綁定時刻；受影響列不為 1 或任何一步失敗，連線在送出認證之前中止。其後同一候選的重試與驗證以這份快照比對，快照與自身列不符（列缺失、待重新記錄、世代或指紋改變）即停止。升級前建立的候選為 `legacy`、快照欄為零值，一般候選的列存在即視為秘密已送出或結果未知，故 `legacy` 候選不會被綁定成新身分。快照欄與去重鍵不進任何 DTO
- **憑證快照三欄同時是重試排程的分流依據**：帶憑證識別與目標版本者屬某一輪輪替的成員，
  一律交回成員路徑推進。走錯路徑會在共用憑證上多開一個版本、在成員轉移之外改寫就位版本，
  拆分模式下更會把那台唯一的新秘密寫回原本要脫離的共用憑證。
- **安全紅線**: `password_enc`／`private_key_enc` 須登記於 `envelopeMigrationTargets`
  （AST 守衛 `envelope_targets_guard_test.go` 強制），漏登會使退役 DEK 銷毀前的引用掃描誤判零引用。

---

### 17. SecurityPolicy（安全政策 key-value）

**表名**: `security_policies`
**檔案**: `backend/internal/model/security_policy.go`
**建表方式**: baseline（`baseline_schema_identity.go`）＋增量 `20260903_security_policies_value_text`
（`migration_security_policies_value_text.go`，`value` 由 `varchar(128)` 放寬為 `text`）。
無列時以常數表出廠預設生效，故 seed 不需預先物化政策列

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `Key` | string | `primaryKey;size:64` | `key` | 政策鍵（值域見下） |
| `Value` | string | `type:text;not null` | `value` | 政策值（一律字串存放，型別語義由服務層常數表定義） |
| `UpdatedBy` | string | `size:100` | `updated_by` | 最後修改者 |
| `UpdatedAt` | time.Time | - | `updated_at` | 最後修改時間 |

**政策鍵值域**（常數表 `service.policyDefs`；出廠預設多為易用取向）。
**設定鍵不承載合規要求**：某一組規範對某個鍵要求什麼值，是 `policy_clause_controls`
的資料（內建組由種子產生），判定與「一次滿足所有政策」都讀那一份:

| Key | 型別 | 出廠預設 | 方向 | 說明 |
|-----|------|--------|------|------|
| `lockout_max_attempts` | int | `10` | max | 登入失敗鎖定次數上限（0=停用；上界 1000） |
| `lockout_duration_minutes` | int | `30` | min | 鎖定時長（上界 10080＝7 天，防 int64 溢位） |
| `password_min_length` | int | `12` | min | 密碼最小長度（上界 128） |
| `password_require_alnum` | bool | `true` | - | 密碼須含字母與數字 |
| `password_history_count` | int | `4` | min | 禁止重用最近密碼筆數（0=停用；**上界 24**） |
| `force_change_on_reset` | bool | `true` | - | 管理員重設後強制改密 |
| `mfa_required` | enum | `off` | 序位 | 多因子強制範圍（弱→強：`off`/`admin_only`/`all`） |
| `web_idle_minutes` | int | `60` | max | Web 會話閒置逾時（0=停用；上界 10080） |
| `web_max_session_hours` | int | `12` | - | Web 會話最長時數（0=不限；上界 8760；PCI 未規定不評估符合性） |
| `session_idle_minutes` | int | `60` | max | 協議會話閒置逾時（0=停用；上界 10080；以 `SSH_IDLE_TIMEOUT_MINUTES` 初始化） |
| `session_max_minutes` | int | `0` | - | 協議會話最長時長（0=不限；上界 525600；以 `SSH_MAX_SESSION_MINUTES` 初始化） |
| `inactive_disable_days` | int | `0` | max | 閒置帳號自動停用天數（0=關閉；上界 3650） |
| `retention_audit_log_days` | int | `0` | min | 操作日誌保留天數（0=永久保留＝未定義保留政策，判不符；其餘值須在 7 至 3650） |
| `retention_session_command_days` | int | `0` | min | 指令流保留天數（0=永久保留，判不符；其餘值須在 7 至 3650） |
| `retention_alert_days` | int | `0` | min | 告警記錄保留天數（0=永久保留，判不符；其餘值須在 7 至 3650） |
| `retention_recording_days` | int | `90` | min | 會話錄影保留天數（0=永久保留；其餘值須在 7 至 3650；初始值由 `RECORDING_RETENTION_DAYS` 播種，播種值落在 1 至 6 會被忽略） |
| `retention_keystroke_days` | int | `0` | min | 鍵盤紀錄保留天數（0=永久保留；其餘值須在 7 至 3650；不受檢查點跨鍵約束） |
| `daily_review_enabled` | bool | `false` | - | 每日審閱簽核（保留變更歷史，見 `security_policy_history`） |
| `daily_review_timezone` | timezone | `UTC` | - | 每日簽核的業務時區（IANA 名稱，以 `time.LoadLocation` 驗證，拒 `Local` 與空字串；首次啟動依 `TZ` → `/etc/localtime` → `UTC` 播種，已有列不覆蓋；改後自下一個日期生效；保留變更歷史；不對照任何條文） |
| `failure_alert_enabled` | bool | `false` | - | 稽核失效告警通知（失效事件記錄恆開，此鍵僅控通知） |
| `key_cryptoperiod_reminder_days` | int | `0` | max | 金鑰輪替提醒天數（0=不提醒；純提醒不觸發動作） |
| `dek_cache_ttl_seconds` | int | 空 | max | 資料金鑰快取存活期（空=不限期；0=用時現解不留快取；N=固定期限不續期；空值合法為本鍵獨有） |
| `transport_rdp_level` | enum | `off` | 序位 | RDP 傳輸強制等級（弱→強：`off`/`warn`/`strict`） |
| `transport_vnc_level` | enum | `off` | 序位 | VNC 傳輸強制等級（同上） |
| `transport_db_level` | enum | `off` | 序位 | 資料庫傳輸強制等級（同上） |
| `transport_ldap_level` | enum | `off` | 序位 | LDAP 傳輸強制等級（登入時 runtime 閘；strict 拒 LDAP 登入本地帳號不受影響） |
| `transport_syslog_level` | enum | `off` | 序位 | syslog 傳輸強制等級（同上） |
| `transport_notify_level` | enum | `off` | 序位 | 通知傳輸強制等級（同上） |
| `transport_consent_ttl_days` | int | `90` | - | 傳輸風險同意效期（0=永不過期；上界 3650；PCI 未規定不評估符合性） |
| `access_policy_default` | enum | `open` | 序位 | 全域預設存取政策段位（弱→強：`open`/`reason`/`approval`；資產未個別設定時生效） |
| `access_request_max_duration_minutes` | int | `1440` | max | 申請時長上限（上界 525600＝1 年） |
| `access_request_pending_timeout_hours` | int | `72` | max | 申請待審逾時時限（上界 8760＝1 年） |
| `break_glass_enabled` | bool | `false` | - | 破窗緊急連線開關（opt-in，關閉期緊急通道＝admin 豁免） |
| `break_glass_duration_minutes` | int | `60` | max | 破窗票證固定時窗（上界 1440＝1 天；不開放破窗人自填） |
| `break_glass_review_timeout_hours` | int | `24` | max | 破窗補審逾期時限（上界 720＝30 天；逾期升級告警） |
| `access_revoke_disconnect` | bool | `false` | - | 撤銷即斷線（出廠關＝只擋新連線；建議開，與到期語義一致的預設取捨） |
| `login_banner_title` | text | 空字串 | - | 登入前告示標題（上限 120 字元、單行；空即不顯示標題） |
| `login_banner_body` | text | 空字串 | - | 登入前告示內文（上限 2000 字元、可換行；空即登入頁不顯示告示，標題不會單獨顯示） |

**設計說明**:
- 服務層 typed accessor（Get/GetInt/GetBool）＋ 30 秒 TTL 快取（「更新即失效」不等 TTL）
- `text` 型的兩鍵字元數上限**以 Unicode code point 計**，寫入時先正規化（換行統一為 `\n`、去首尾空白）
  再驗證，落庫與讀出的都是正規化後的值；控制字元（TAB 與多行鍵的換行除外）與超長值一律拒絕。
  這是 `value` 由 `varchar(128)` 放寬為 `text` 的原因——文字型的值放不進原本的長度
  （放寬欄位而非另立一張表，是為了讓文字鍵沿用政策機制既有的批次原子、變更稽核與快取）
- `SeedFromEnv` 以既有環境變數初始化（僅在 DB 尚無該鍵列時），升級相容
- 常數表打錯字（enum PCIValue 非成員、int 預設不可解析等）在啟動時 panic（常數表自檢），寧可不上線也不靜默誤判符合性

---

### 18. PasswordHistory（密碼歷史）

**表名**: `password_histories`
**檔案**: `backend/internal/model/security_policy.go`
**建表方式**: baseline（`baseline_schema_identity.go`）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `UserID` | uint | `not null;index` | `user_id` | 所屬用戶 |
| `PasswordHash` | string | `not null` | `-` | bcrypt 雜湊（永不輸出） |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |

**設計說明**:
- 每次設定密碼（建立帳號/seed/自助改密/admin 重設）都寫入一筆；改密時**逐筆以該筆當初的演算法**比對近 N 筆（`password_history_count`）拒絕重用（PCI 8.3.7）。
  **歷史列不可重新雜湊**（write-once）：轉換需要明文而系統沒有明文，且偷偷升級比中的那筆會使「撞到第幾筆」成為可觀察側信道。
  **上界 24 的理由**：每多一筆歷史就多一次密碼雜湊比對，直接決定改密請求的成本——實測設 100 時單次改密約 8 秒（登入的 103 倍），而改密端點對外暴露
- 初始密碼也入表，否則首次強制改密可設回原密碼
- 歷史裁剪保底 4 筆：政策調低（含 0=關閉）時仍保留 PCI 建議筆數，避免日後調回時歷史已被清空

---

### 19. RefreshToken（Web 會話刷新憑證）

**表名**: `refresh_tokens`
**檔案**: `backend/internal/model/refresh_token.go`
**建表方式**: baseline（`baseline_schema_identity.go`；PCI 8.2.8）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `UserID` | uint | `not null;index` | `user_id` | 所屬用戶 |
| `TokenHash` | string | `size:64;uniqueIndex;not null` | `-` | 憑證明文的 SHA-256 hex（明文僅發放當下回傳，DB 只存雜湊） |
| `SessionStartedAt` | time.Time | `not null` | `session_started_at` | 絕對壽命錨點（登入時刻）；rotation 沿用不重置 |
| `ExpiresAt` | time.Time | `not null` | `expires_at` | 絕對壽命（登入時刻 + `web_max_session_hours`；0=不限時為遠期哨兵 10 年） |
| `LastUsedAt` | time.Time | `not null` | `last_used_at` | sliding 閒置錨點（發放與每次刷新時間，8.2.8 閒置判定基準） |
| `AuthMethod` | string | `size:32` | `-` | 認證脈絡：本會話以何種方式建立。零值＝本地／LDAP 登入 |
| `ProviderID` | uint | `index` | `-` | 認證脈絡：由哪個 `oidc_providers.id` 認證；0＝不受任何 provider 停用影響。同 migration |
| `AuthEpoch` | int | `not null;default:0` | `-` | 認證脈絡：簽發當下的 provider 世代（`oidc_providers.auth_epoch` 快照），刷新時比對現行值。同 migration |
| `CredEpoch` | int | `not null;default:0` | `-` | 認證脈絡：簽發當下的使用者世代（`users.credential_epoch` 快照）。同 migration |
| `RevokedAt` | *time.Time | `index` | `revoked_at,omitempty` | 撤銷時間 |
| `RestoreGeneration` | string | `size:64;not null;default:''` | `-` | 簽發當下的還原世代（第 65 節），空字串＝簽發於從未還原過的世代。刷新時與目前世代不同即拒絕（不撤銷、不改列）；rotation 沿用舊列的值。由增量 `20261017_permission_state_attestation` 加欄 |
| `RevokedReason` | string | `size:32` | `revoked_reason,omitempty` | 撤銷原因（見下），供稽核與 reuse detection 判別 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |

**撤銷原因常數**:
```go
const (
    RefreshRevokeRotated        = "rotated"          // 正常輪替：舊憑證作廢、鏈上有新憑證
    RefreshRevokeLogout         = "logout"           // 使用者登出
    RefreshRevokePasswordChange = "password_change"  // 改密撤銷全部會話（8.3.5 語義延伸）
    RefreshRevokeDisabled       = "disabled"         // 帳號停用（admin）撤銷全部
    RefreshRevokeLocked         = "locked"           // 帳號自動鎖定撤銷全部（不砍協議會話）
    RefreshRevokeReuseDetected  = "reuse_detected"   // 已輪替憑證被重放 → 家族撤銷（RFC 9700）
    RefreshRevokeIdleTimeout    = "idle_timeout"     // 閒置逾政策窗口（8.2.8）
    RefreshRevokeExpired        = "expired"          // 逾絕對壽命
    RefreshRevokeProviderDisabled = "provider_disabled" // provider 停用／刪除／密鑰輪替
    RefreshRevokeCredentialEpoch  = "credential_epoch"  // 使用者憑證世代推進（解綁外部身分／改為僅外部登入等）
)
```

另有一個值不是 Go 常數：`restore`，由管理腳本把沒有權限模型的備份還原到舊版時以單一交易寫入（`scripts/custodexa/lib/restore_db_check.sh` 的 `cx_rs_legacy_return`；`agent_tokens.revoke_note` 同值）。

**設計說明**:
- 刷新時輪替（舊列標 `rotated`、發新列）；已輪替列再被提交＝憑證洩漏訊號，撤銷該使用者全部 refresh（家族撤銷，RFC 9700）
- **rotation 必須顯式沿用四個認證脈絡欄位**：現行 rotation 只複製五個欄位，
  不顯式沿用則 access token 輪替一次（分鐘級）後撤銷目標即失聯，provider 停用時「正在使用中的會話一個都撤不到」；
  對應測試須**先輪替再停用**，否則恆綠而無效
- 明文為密碼學隨機 256 bit（64 字元 hex），DB 只存 SHA-256：DB 洩漏不等於憑證洩漏
- 與短效 access token（15 分固定）搭配：access 無狀態、快過期，長期會話續命全靠此表的 rotation

---

### 20. AccessReview（週期性存取複審簽核）

**表名**: `access_reviews`
**檔案**: `backend/internal/model/access_review.go`
**建表方式**: baseline（`baseline_schema_authz.go`，PCI 7.2.4）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `ReviewedBy` | uint | `not null` | `reviewed_by` | 複審者用戶 ID |
| `ReviewerName` | string | `size:50` | `reviewer_name` | 複審者名稱（反正規化快照） |
| `ReviewedAt` | time.Time | `not null` | `reviewed_at` | 複審時間 |
| `Scope` | string | `size:200;not null` | `scope` | 複審範圍描述（v1 為全庫：`全部使用者存取權（user × asset/group × permission）`） |
| `Note` | string | `type:text;not null` | `note` | 複審結論備註（管理層確認語意） |
| `AuthorizationCount` | int | `not null` | `authorization_count` | 複審當下的授權筆數（快速摘要） |
| `MatrixSnapshot` | string | `type:text;not null` | `-` | 複審當下完整存取矩陣的 JSON 快照（不可變證據，永不輸出 JSON；可另行匯出/檢視） |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |

**設計說明**:
- append-only 不可變證據：ORM 層 `BeforeUpdate`/`BeforeDelete` 一律回 `ErrAccessReviewImmutable`（縱深防禦，比照 AuditLog），即使誤加 update 路徑也不會靜默竄改快照
- v1 補償控制：一筆簽核＝複審者＋時間＋範圍＋結論＋矩陣快照；完整逐列 campaign（保留/撤銷決策）列 v1.1
- 回應與列表不帶大型 `MatrixSnapshot`（避免回應肥大），快照僅供證據匯出/檢視取用

---

### 21. DailyReviewLog（每日審閱簽核）

**表名**: `daily_review_logs`
**檔案**: `backend/internal/model/daily_review.go`
**建表方式**: baseline（`baseline_schema_audit.go`，PCI 10.4.1/10.4.1.1）＋增量 `20261012_daily_review_signoff` 加 11 欄並回填

每個所屬日至多一筆。**所屬日與簽核時刻分欄**：`review_date` 是審哪一天，`signed_at` 是哪個時刻簽的，後者只由伺服器寫入。切日時區、該日起訖與準時期限存在列上，之後改業務時區不會改變已簽的紀錄。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `ReviewDate` | string | `type:varchar(10);not null;uniqueIndex` | `review_date` | 所屬日（業務時區的 YYYY-MM-DD；每日至多一筆） |
| `ReviewerID` | uint | `not null` | `reviewer_id` | 簽核者 ID |
| `ReviewerName` | string | `type:varchar(100);not null` | `reviewer_name` | 簽核者名稱（反正規化） |
| `SnapshotJSON` | string | `type:text;not null` | `snapshot_json` | 簽核當下的事件計數快照。新列為 `{date, login_failures, login_failures_source, high_risk_ops, high_risk_ops_source, unreviewed_alerts, alerts_total, alerts_benign, alerts_escalated, alerts_source}`，來源已清除的項目計數為 null；升級前的列維持 `{date, login_failures, unreviewed_alerts, high_risk_ops}` |
| `Note` | string | `type:text` | `note` | 備註（選填，至多 500 字） |
| `CreatedAt` | time.Time | - | `created_at` | 列的建立時刻（ORM 慣例欄）；對外的簽核時刻讀 `signed_at` |
| `SignedAt` | time.Time | `not null`（timestamptz） | `signed_at` | 簽核時刻，伺服器受理時取當下時間；升級前的列回填為 `created_at` |
| `Timezone` | string | `type:varchar(64);not null` | `timezone` | 切出這一天所用的 IANA 時區 |
| `TimezoneInferred` | bool | `not null;default:false` | `timezone_inferred` | 時區是升級時推定的（升級前的列為 true） |
| `WindowStart` | time.Time | `not null`（timestamptz） | `window_start` | 該日起點（含） |
| `WindowEnd` | time.Time | `not null`（timestamptz） | `window_end` | 該日終點（不含）；改時區的轉換日可能不是 24 小時 |
| `DueAt` | time.Time | `not null`（timestamptz） | `due_at` | 準時期限：所屬日加兩個日曆日在同一時區的 00:00 |
| `Late` | bool | `not null` | `late` | 是否遲簽（`signed_at >= due_at`） |
| `DelayReason` | *string | `type:text` | `delay_reason` | 延遲原因；只在遲簽時保存（至多 500 字），準時為 NULL |
| `Coverage` | string | `type:varchar(16);not null` | `coverage` | 時間窗涵蓋方式：`full_day`，或 `until_signed`（升級前的列，快照只涵蓋到簽核時刻） |
| `SourceStatus` | string | `type:varchar(16);not null` | `source_status` | 簽核當下三類來源中最差的完整性狀態：`complete`／`partial`／`purged` |
| `EnabledBasis` | string | `type:varchar(16);not null;default:recorded` | `enabled_basis` | 這一天在啟用範圍內的依據，簽核時固化：`recorded`，或 `presumed_purged`／`presumed_gap`／`presumed_tail`（升級時無法證明、推定為開） |

---

### 21a. SecurityPolicyHistory（安全政策變更歷史）

**表名**: `security_policy_history`
**檔案**: `backend/internal/model/security_policy.go`
**建表方式**: 增量 `20261012_daily_review_signoff`

只記錄標了「保留歷史」的政策鍵（`daily_review_enabled`、`daily_review_timezone`）。寫入在政策更新的同一交易內，先取交易級鎖再讀舊值，同值不寫；每日簽核的行事曆（各所屬日的時區、起訖與是否在啟用範圍）由這張表重播得出。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey`（bigserial） | `id` | 主鍵 |
| `PolicyKey` | string | `type:varchar(64);not null;index:idx_security_policy_history_key_at,priority:1` | `policy_key` | 政策鍵 |
| `OldValue` | string | `type:text;not null` | `old_value` | 變更前的值（升級寫入的時區初值列為空字串；首次啟動播種列為該鍵的出廠預設值） |
| `NewValue` | string | `type:text;not null` | `new_value` | 變更後的值 |
| `ChangedAt` | time.Time | `not null;index:idx_security_policy_history_key_at,priority:2`（timestamptz） | `changed_at` | 變更時刻 |
| `ChangedBy` | string | `type:varchar(100);not null` | `changed_by` | 變更者 |
| `Source` | string | `type:varchar(32);not null` | `source` | 來源：`policy_update`（管理端寫入）、`seed`（首次啟動播種）、`migration_upgrade`（升級時的時區初值）、`migration_audit_log`、`migration_policy_row`、`migration_sign_record`、`migration_presumed_purged`、`migration_presumed_gap`、`migration_presumed_tail`（升級時重建的啟用歷史；後三者表示推定為開） |

索引：`idx_security_policy_history_key_at` `(policy_key, changed_at)`。

---

### 22. AuditFailureEvent（稽核機制失效事件）

**表名**: `audit_failure_events`
**檔案**: `backend/internal/model/audit_failure.go`
**建表方式**: baseline（`baseline_schema_audit.go`，PCI 10.7.2/10.7.3；記錄恆開）。
`idx_failure_events_single_open` partial unique 承載「一機制至多一個未結案失敗區間」，
以 `pg_get_indexdef` 逐字比對釘在 `baselineStructuralAssertions`

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Mechanism` | string | `type:varchar(30);not null;index:idx_failure_mechanism_open` | `mechanism` | 機制（`audit_write`/`syslog_forward`/`recording_probe`/`recording_text`/`recording_graphics`/`session_record`/`kek_retirement`/`source_policy`） |
| `StartedAt` | time.Time | `not null` | `started_at` | 失效開始 |
| `EndedAt` | *time.Time | `index:idx_failure_mechanism_open` | `ended_at` | 恢復時間（null=進行中；同機制進行中去重，另有 partial 唯一索引 `idx_failure_events_single_open` 強制） |
| `Cause` | string | `type:text;not null` | `cause` | 失效原因散文（10.7.3）。**本欄為顯示 fallback**（zh-TW 短語＋forensic detail），權威表述改為 `CauseCode`；保留以免未改查譯的既有讀取點白屏 |
| `CauseCode` | string | `size:64;not null;default:''` | `cause_code` | 失效原因機器碼＝權威表述，值域見 `model/audit_failure.go` 的 `Cause*` 常數；三語短語由 `internal/notifycat` cause 詞庫渲染。 |
| `CauseParams` | string | `type:text;not null;default:''` | `cause_params` | `CauseCode` 的參數（JSON 字串；API 輸出時解碼為物件）。含 `detail` 鍵時為 forensic 明細（底層 err 原文），**不進出站 payload**。 |
| `Details` | string | `type:text` | `details` | 詳情（forensic 原文，定性不翻譯） |

**設計說明**:
- 新增 cause code 常數＝同時補三語詞庫鍵，否則 `TestCauseEnumMatchesModel`／`TestLexiconCompleteness` 轉紅；碼值即 DB 與前端契約，改值等同 migration
- dev 階段不轉存量：既有列 `cause_code`/`cause_params` 為空字串，前端沿 `cause` 散文顯示

---

### 23. SyslogSetting（syslog 轉發設定）

**表名**: `syslog_settings`
**檔案**: `backend/internal/model/syslog_setting.go`
**建表方式**: baseline（`baseline_schema_platform.go`，PCI 10.3.3；單列表 ID=1）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 恆為 1 |
| `Enabled` | bool | `not null;default:false` | `enabled` | 轉發開關 |
| `Host` | string | `type:varchar(255);not null;default:''` | `host` | 目的地主機 |
| `Port` | int | `not null;default:514` | `port` | 目的地埠 |
| `Protocol` | string | `type:varchar(10);not null;default:'udp'` | `protocol` | `udp`/`tcp`/`tcp+tls` |
| `TLSCA` | string | `type:text;not null;default:''` | `tls_ca` | 驗證伺服器憑證的 CA（PEM；空=系統信任庫） |
| `UpdatedBy` | string | `type:varchar(100)` | `updated_by` | 最後修改者 |
| `UpdatedAt` | time.Time | - | `updated_at` | 最後修改時間 |

---

### 24. ExportSigningKey（匯出簽章金鑰）

**表名**: `export_signing_keys`
**檔案**: `backend/internal/model/signing_key.go`
**建表方式**: baseline（`baseline_schema_platform.go`，PCI 10.3.4；單列表 ID=1，首啟自動生成）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 恆為 1 |
| `PrivateKeyEnc` | string | `type:text;not null` | `-` | Ed25519 私鑰（AES 加密，同 `ENCRYPTION_KEY`；金鑰變更後既有簽章鑰不可解=啟動報錯不靜默重生） |
| `PublicKey` | string | `type:varchar(64);not null` | `public_key` | 公鑰（base64，供下載端點） |
| `CreatedAt` | time.Time | - | `created_at` | 生成時間 |

---

### 25. IntegrityBaseline（完整性啟用基準）

**表名**: `integrity_baselines`
**檔案**: `backend/internal/model/integrity_baseline.go`
**建表方式**: baseline（`baseline_schema_audit.go`，PCI 10.3.4；單列表 ID=1，首啟寫入當下時間與最大列 id）
**Migration**: `20260715_integrity_baseline_max_log_id`（既有基準以 created_at 邊界一次性回填 max_log_id）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 恆為 1 |
| `BaselineAt` | time.Time | `not null` | `baseline_at` | 完整性功能啟用時間（顯示與記載用） |
| `MaxLogID` | uint | DB 端 default 0 | `max_log_id` | 基準建立當下 audit_logs 最大 id。驗證端點對「基準後（id > max_log_id）仍空 HMAC」的列判不符（堵竄改＋清空 HMAC、回填時間插列規避），基準前（id <= max_log_id）空 HMAC 列歸 Legacy。以不可回填的自增 id 判定，非 created_at——created_at 可被插入端指定，判別力不足 |

---

### 26. DataKey（信封加密金鑰表）

**表名**: `data_keys`
**檔案**: `backend/internal/model/data_key.go`
**建表方式**: baseline（`baseline_schema_platform.go`，PCI Req 3 自我要求框架）。
`idx_data_keys_purpose_version_kek` partial unique（`WHERE kek_retired_at IS NULL`）承載「同 slot 至多一列帶材料」，
使退役列得以保留指紋史而不佔活動唯一鍵；以 `pg_get_indexdef` 逐字比對釘在 `baselineStructuralAssertions`

每列一把被 KEK（`ENCRYPTION_KEY`）包裹的金鑰材料。每 purpose 同時僅一把 active；retired 鑰永久保留供舊資料解密與歷史驗章，不得刪除。KEK 重包過渡期同一 (purpose, version) 允許新舊 kek_id 各一列並存；新 KEK 開機驗證成功後的切換收尾為軟刪除退役——舊 kek_id 包裹列不硬刪，改標 `kek_retired_at`＋`kek_retired_by`（replacement KEK 指紋）＋`kek_retired_reason=switched`。

**材料保留至顯式清理**：退役（含放棄重包的 `reason=abandoned`）**不清空** `wrapped_key`，使最後手段回退在資料層始終可行；材料銷毀的唯一發生點是管理員顯式呼叫 `DELETE /api/v1/keys/retired-material`（全收斂閘＋逐 slot 自證＋退役 DEK 版本引用掃描三道閘）。清理後該列成「已清理佔位」（`wrapped_key=''`、`status=retired`），列本身與 kek_id 指紋、退役軌跡永久保留，使版本鏈不斷號、載入時跳過解包。金鑰明文不落庫。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Purpose` | string | `type:varchar(32);not null;uniqueIndex(1)` | `purpose` | 用途：`data`（資產憑證/通知 secret 等落庫資料）、`audit_integrity`（稽核 HMAC 蓋章鑰） |
| `Version` | int | `not null;uniqueIndex(2)` | `version` | 版本；audit_integrity 的 0 為 legacy 派生鑰快照 |
| `WrappedKey` | string | `type:text;not null` | `-` | KEK 包裹後金鑰材料（base64），不經 API 回傳 |
| `KEKID` | string | `type:varchar(32);not null;uniqueIndex(3)` | `kek_id` | 包裹所用 KEK 指紋（SHA-256 前 8 bytes hex）；開機一致性檢查與重包識別 |
| `Status` | string | `type:varchar(16);not null` | `status` | `active` / `retired` |
| `CreatedAt` | time.Time | - | `created_at` | 生成時間 |
| `RetiredAt` | *time.Time | - | `retired_at` | DEK 退役時間（nullable；與 KEK 切換正交，屬 DEK Status 維度） |
| `KEKPending` | bool | `not null;default:false` | `kek_pending` | KEK 待切換 pending 標記：RewrapKEK 以新 KEK 重包的過渡列；切換完成（現行 KEK 指向此 clone）後轉 false 成為現行。與 DEK Status 正交 |
| `KEKRetiredAt` | *time.Time | `index` | `kek_retired_at` | KEK 軟退役時間（nullable，index）：非 NULL 表此列 KEK 已退役、不參與現行金鑰解析；**材料保留至顯式清理**，清理後 `wrapped_key` 才為空 |
| `KEKRetiredBy` | string | `type:varchar(32);not null;default:''` | `kek_retired_by` | 退役時記錄的 replacement KEK 指紋（切換到的新 KEK）；供 KEK 退役史正確呈現 from→to（多次 A→B→C 切換不誤配） |
| `KEKRetiredReason` | string | `type:varchar(16);not null;default:''` | `kek_retired_reason` | 退役原因：`switched`＝切換收尾退役（曾在役，有 replacement）／`abandoned`＝放棄重包退役（從未在役，`kek_retired_by` 為空）。載入時的定向錯誤指引依此分流 |

**合法欄位形狀五種**（載入開頭驗證，非法形狀 fail-close）：
1. **live**：`kek_pending=false`、`kek_retired_at=NULL`、`kek_retired_by=''`、有 `wrapped_key`
2. **pending**：`kek_pending=true`、`kek_retired_at=NULL`、`kek_retired_by=''`、有 `wrapped_key`
3. **retired-switched**：`kek_pending=false`、`kek_retired_at!=NULL`、`kek_retired_by!=''`、`reason=switched`；`wrapped_key` 保留或已清理皆合法
4. **retired-abandoned**：`kek_pending=false`、`kek_retired_at!=NULL`、`kek_retired_by=''`（無 replacement）、`reason=abandoned`；材料同上
5. **purged-placeholder**：顯式清理後的退役 DEK 版本現行列——`wrapped_key=''` 且 `status=retired`，載入時跳過解包、版本鏈不斷號

**唯一索引**：`idx_data_keys_purpose_version_kek (purpose, version, kek_id) WHERE kek_retired_at IS NULL`——partial：退役列自軟刪除後永久保留指紋史，不得佔用活動唯一鍵。

---

### 27. TransmissionConsent（傳輸風險同意記錄）

**表名**: `transmission_consents`
**檔案**: `backend/internal/model/transmission_consent.go`
**建表方式**: baseline（`baseline_schema_audit.go`）

per user×asset 一列（唯一索引冪等更新）。不存 `expires_at`——效期以 `consented_at`＋政策 `transport_consent_ttl_days`
讀時動態判定（政策改動立即全域生效）；失效另靠 `risk_fingerprint` 比對（資產傳輸屬性變更即不符，同意自然作廢）。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `UserID` | uint | `not null;uniqueIndex(user_asset)` | `user_id` | 同意者 |
| `AssetID` | uint | `not null;uniqueIndex(user_asset);index` | `asset_id` | 資產 |
| `RiskFingerprint` | string | `size:64;not null` | `risk_fingerprint` | 同意當下風險項集合的確定性雜湊（sha256 hex，僅雜湊 key） |
| `RiskItems` | string | `type:text;not null` | `risk_items` | 同意當下的風險項清單（JSON，含 key＋label） |
| `ConsentedAt` | time.Time | `not null` | `consented_at` | 最近一次同意時間（重複同意冪等刷新） |

---

### 28. SchemaMigration（migration 版本追蹤）

**表名**: `schema_migrations`
**檔案**: `backend/internal/database/migrations.go`
**建表方式**: **不由 baseline 建立**——`RunMigrations` 的 bootstrap DDL
（`migrations.go` 的 `schemaMigrationsBootstrapDDL`），也是產品程式碼中唯一的 `CREATE TABLE IF NOT EXISTS`。
雞生蛋：baseline 該不該執行正是靠讀本表判定，故它必須先於 baseline 存在。**全庫唯一的例外**：其餘表中 46 張由 baseline 建立、43 張由其後的增量 migration 建立

| 欄位 | 類型 | GORM Tags | 說明 |
|------|------|-----------|------|
| `Version` | string | `primaryKey;size:50` | migration 版本字串 |
| `AppliedAt` | time.Time | `not null` | 執行時間 |

---

### 29. UserGroup（使用者群組）

**表名**: `user_groups`（成員關聯表 `user_group_members` 由 baseline 顯式建表，見 `backend/internal/database/baseline_schema_identity.go`；程式碼中零 `AutoMigrate`——改 model 不會自動建表或加欄）
**檔案**: `backend/internal/model/user_group.go`
**建表方式**: baseline（`baseline_schema_identity.go`）建 `idx_user_groups_name` 唯一索引；增量 `20261115_user_group_name_live_unique` 把它換成部分唯一索引 `(name) WHERE deleted_at IS NULL`（與 `idx_users_username` 同型）：名稱的唯一性只計未刪除列，軟刪除的群組保留原名但不再佔用該名稱；
成員關聯表 `user_group_members` 另見 29b

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `Name` | string | `uniqueIndex;not null;size:100` | `name` | 群組名稱（唯一） |
| `Description` | string | `size:500` | `description` | 描述 |

**關聯**:
- `Users []User` - 多對多（透過 `user_group_members` 表，一人可屬多群）

**語義**：授權主體的分組維度，與 RBAC 的 Role 正交——Role 管職能（端點權限）、UserGroup 管授權分組（資產可及範圍），不可混用。刪除群組時 service 層於同一交易內軟刪成員關係＋掛該群組的全部授權記錄，稽核日誌記連動撤銷筆數（`resource=user_group`）。

---

### 29b. user_group_members（用戶×群組關聯表）

**表名**: `user_group_members`
**檔案**: `backend/internal/model/identity_group_mapping.go`；使用者與群組的多對多關聯由此表承載。
**建表方式**: baseline（`baseline_schema_identity.go`），複合主鍵 `(user_group_id, user_id)`，
兩條外鍵 `fk_user_group_members_user`→`users(id)`、`fk_user_group_members_user_group`→`user_groups(id)`；`20260930_identity_group_mappings` 加 `manual boolean NOT NULL DEFAULT true`。本表有明確 model，納入 schema parity。

| 欄位（baseline） | 類型 | 說明 |
|------------------|------|------|
| `user_group_id` | bigint NOT NULL | 群組；複合主鍵之一 |
| `user_id` | bigint NOT NULL | 使用者；複合主鍵之一 |
| `manual` | boolean NOT NULL DEFAULT true | 既有成員回填為手動；手動支持或任一映射規則支持存在時保留有效列 |

無 `created_at`／`deleted_at`：關聯為硬刪——刪群組與刪使用者皆以
`DELETE FROM user_group_members`（`modules/identity/user_group_service.go:125`、`user_service.go:557`）
在同一交易內清成員列。

---

### 30. AccessRequest（連線申請單）

**表名**: `access_requests`
**檔案**: `backend/internal/model/access_request.go`
**建表方式**: baseline（`baseline_schema_authz.go`），含 `idx_access_request_pending_dedup` partial unique
（謂詞含 status 條件，GORM tag 表達不了，故只能由顯式 DDL 承載）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primaryKey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `RequesterID` | uint | `not null;index` | `requester_id` | 申請人 |
| `AssetID` | uint | `not null;index` | `asset_id` | 第一項資產鏡像 |
| `Reason` | string | `varchar(1000);not null` | `reason` | 連線事由（必填） |
| `RequestedDurationMinutes` | int | `not null` | `requested_duration_minutes` | 申請時長（≤政策上限，service 層驗證） |
| `RequestedDateStart` | *time.Time | - | `requested_date_start,omitempty` | 預約起始（空＝立即） |
| `Accounts` | AccountScope（`[]string`） | `type:text`（DB 端 NOT NULL DEFAULT `["@ALL"]`） | `accounts,omitempty` | 申請的帳號範圍：核准時原樣傳遞給 ticket 授權列；核准人**不得上調**（同既有「時長/起始只可下修」語義，上調等於授出未經申請的帳號）。 |
| `Status` | AccessRequestStatus | `varchar(20);not null;index` | `status` | 狀態機（見下） |
| `ApproverID` | *uint | - | `approver_id,omitempty` | 核准人（自動核准為 NULL＋auto_approved 標記） |
| `DecidedAt` | *time.Time | - | `decided_at,omitempty` | 裁決時間 |
| `DecisionNote` | string | `varchar(1000)` | `decision_note,omitempty` | 裁決備註（拒絕必填） |
| `ApprovedDurationMinutes` | *int | - | `approved_duration_minutes,omitempty` | 核定時長（僅可下修） |
| `ApprovedDateStart` | *time.Time | - | `approved_date_start,omitempty` | 核定起始（僅可推遲） |
| `AutoApproved` | bool | - | `auto_approved` | reason 段自動核准標記（決定者記 system） |
| `AuthorizationID` | *uint | - | `authorization_id,omitempty` | 核准後回填的臨時授權 FK（授權與申請單各自獨立主鍵，不共用 id） |
| `PendingExpiresAt` | time.Time | `not null;index` | `pending_expires_at` | 待審超時時限（建單時以政策鍵計算；scheduler＋讀取惰性過濾雙保險） |
| `Kind` | string | `type:varchar(20)` | `kind` | 單類別 `normal`／`break_glass`（BeforeCreate 空值兜底為 `normal`） |
| `ReviewStatus` | string | `type:varchar(20);index` | `review_status,omitempty` | 破窗補審狀態（空＝非破窗單；`pending_review`→`reviewed`，CAS 防重複補審） |
| `ReviewedBy` | *uint | - | `reviewed_by,omitempty` | 補審人 |
| `ReviewedAt` | *time.Time | - | `reviewed_at,omitempty` | 補審時間 |
| `ReviewDisposition` | string | `type:varchar(20)` | `review_disposition,omitempty` | 補審處置 `confirmed`／`violation`（沿 command_alerts 詞彙） |
| `ReviewNote` | string | `type:varchar(1000)` | `review_note,omitempty` | 補審備註 |
| `ReviewOverdueNotifiedAt` | *time.Time | - | `-` | 逾期升級告警的最近發送時刻（nil＝從未告警）。**記時間戳而非布林**：布林＝每單至多一次，告警響一次後永久靜默，無法承擔「零有效審核者」情境下破窗單的可見性保底（一封通知被漏看，該單即永久沉沒）；記時間戳後由固定 24h 間隔節流**週期重發**，直到有人補審 |
| `RevokedAt` | *time.Time | - | `revoked_at,omitempty` | 提前撤銷時間（附註非狀態轉移，approved 終態不變） |
| `RevokedBy` | *uint | - | `revoked_by,omitempty` | 撤銷人 |
| `RevokeNote` | string | `type:varchar(1000)` | `revoke_note,omitempty` | 撤銷事由 |

| `ExecutorUserID` | *uint | FK users | `executor_user_id,omitempty` | 輔助模式 agent 執行者，建立後不可變；NULL 為申請人執行 |
| `ClosedAt` | *time.Time | - | `closed_at,omitempty` | 任務首次關閉時間，CAS 不覆寫；報告修訂窗的起點 |
| `Items` | []AccessRequestItem | `foreignKey:RequestID` | `items` | 按 id 排序的任務項；舊 asset_id/accounts/authorization_id 為第一項鏡像 |

**狀態機常數**（全轉移 CAS `WHERE status='pending'`，終態不可復活；核准 CAS 另帶 `pending_expires_at > now` 守衛）:
`pending` / `approved` / `rejected` / `cancelled` / `expired`。提前撤銷 SHALL NOT 新增終態——票證軟刪＋單附註 `revoked_*`（保 CAS 不變式）。

**索引**: pending 去重 partial 唯一索引 `(requester_id, asset_id) WHERE status='pending' AND deleted_at IS NULL AND kind='normal'`（原生 SQL；謂詞含 `kind='normal'` 讓破窗單交易內短暫 pending 不撞一般在途單，20260719 加）；破窗待補審 partial 索引 `(review_status) WHERE review_status='pending_review' AND deleted_at IS NULL`。

**關聯**: `Requester User` / `Asset *Asset` / `Approver *User` / `Authorization *AssetAuthorization`

---

### 30a. AccessRequestItem（任務項）

**表名**：`access_request_items`。由 `20260921_access_request_items` 建立並一對一回填既有有效申請；
`20260921_access_request_item_decisions` 補票證 FK、撤銷附註與逐項核准 FK。
兩次增量失敗皆交易回滾；Down 要先停用應用程式的項讀寫，保留證據而不刪表。

| 欄位 | PostgreSQL 型別 | 語義 |
|---|---|---|
| `id` | bigserial PK | 項識別 |
| `created_at,updated_at,deleted_at` | timestamptz | 建立／更新／軟刪除 |
| `request_id` | bigint NOT NULL FK access_requests | 所屬任務 |
| `requester_id` | bigint NOT NULL FK users | 去重用申請人 |
| `asset_id` | bigint NOT NULL FK assets | 該項資產 |
| `accounts` | text | JSON 帳號集合；agent 必須具體列名 |
| `status` | varchar(20) NOT NULL | pending／approved／rejected／revoked |
| `approved_duration_minutes` | bigint NULL | 核定分鐘數 |
| `approved_date_start` | timestamptz NULL | 核定起始 |
| `decided_by` | bigint NULL FK users | 人工決定者；自動核准 NULL |
| `decided_at` | timestamptz NULL | 決定時刻 |
| `revoked_at` | timestamptz NULL | 撤銷時刻 |
| `revoked_by` | bigint NULL FK users | 撤銷者 |
| `revoke_note` | varchar(1000) | 項撤銷事由 |
| `authorization_id` | bigint NULL FK asset_authorizations | 該項唯一 ticket；唯一索引 |
| `policy_snapshot` | jsonb NOT NULL DEFAULT '{}' | 決定時的 segment／required_approvals／auto_basis；不因事後政策修改而改寫 |

partial unique `access_request_items_pending_unique`：`(requester_id,asset_id) WHERE status='pending' AND deleted_at IS NULL`。
另建 request／requester／asset／deleted／status 索引；舊單層去重索引仍保留。
取消／待審到期映射為項 revoked；刪項保留 rejected 證據。整單有 pending 則仍 pending；
全部已授權項到期或被撤銷且無 pending 時，首次寫 closed_at 並終止任務剩餘會話。

---

### 31. ApproverScope（審核範圍）

**表名**: `approver_scopes`
**檔案**: `backend/internal/model/approver_scope.go`
**建表方式**: baseline（`baseline_schema_authz.go`）。兩條 inline CHECK 為本表的核心不變式——
`chk_approver_scope_target`（範圍客體四維恰一）與 `chk_approver_scope_actor`（審核方恰一）；
另有八條 partial 唯一索引（審核方 user／group 兩側 × 四個維度）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primaryKey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除（移除範圍＝軟刪） |
| `ApproverID` | *uint | `uniqueIndex:idx_approver_scope_*（partial）` | `approver_id,omitempty` | 審核方個人（與群組恰一；須具 approver 角色，service 層驗證） |
| `ApproverGroupID` | *uint | `uniqueIndex:idx_approver_scope_g_*（partial）` | `approver_group_id,omitempty` | 審核方群組（群組即資格：成員自動具審核資格） |
| `AssetID` | *uint | `uniqueIndex:idx_approver_scope_asset` | `asset_id,omitempty` | 客體資產（四維恰一） |
| `AssetGroupID` | *uint | `uniqueIndex:idx_approver_scope_agroup` | `asset_group_id,omitempty` | 客體節點（含子樹，四維恰一） |
| `SubjectUserID` | *uint | `uniqueIndex:idx_approver_scope_suser` | `subject_user_id,omitempty` | 申請人側：使用者（四維恰一） |
| `SubjectGroupID` | *uint | `uniqueIndex:idx_approver_scope_sgroup` | `subject_group_id,omitempty` | 申請人側：使用者群組（四維恰一，成員異動即時反映） |
| `GrantedBy` | uint | `not null` | `granted_by` | 分配者（admin only，入稽核） |

**語義**：條目＝審核方（個人 XOR 群組）×客體（四維恰一）。資產側與授權客體同構（範圍命中＝直配資產
OR 經節點含子樹）；申請人側＝申請人本人 OR 所屬群組（OR 資格擴充，非收斂路由）。裁決資格＝〔資產側 OR
申請人側命中〕且操作者為審核方（本人或群組成員）OR admin；審核資格閘＝具 approver 角色 OR 屬任一審核方
群組（即時查）。資產側隱含範圍內資產 `view` 可視（個人與群組成員同語義）；申請人側不隱含任何資產可視。
不隱含連線權、不進複審矩陣。八條 partial 唯一索引（`WHERE deleted_at IS NULL`，個人側/群組側各四）
防同審核方×同客體重複配置。
範圍命中 SQL 集中於 `repository/asset_authorization_repository.go` 家族區（單筆祖先方向／列表後代方向，
等價性測試釘住），禁止另寫等價 SQL。

---

### 32. AccessRequestApproval（申請單核准記錄）

**表名**: `access_request_approvals`
**檔案**: `backend/internal/model/access_request_approval.go`
**建表方式**: baseline 加 `20260921_access_request_item_decisions`；`(item_id,request_id,approver_id)` 唯一，`item_id IS NULL` 的歷史列另保留 `(request_id,approver_id)` partial unique

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primaryKey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 投票時間 |
| `RequestID` | uint | `not null;uniqueIndex:idx_request_approval_once;index` | `request_id` | 申請單 |
| `ItemID` | *uint | FK access_request_items；index；uniqueIndex | `item_id,omitempty` | 逐項投票對象；歷史列可 NULL |
| `ApproverID` | uint | `not null;uniqueIndex:idx_request_approval_once` | `approver_id` | 核准人（同項同人唯一；重複核准由索引硬擋） |
| `Note` | string | `type:varchar(1000)` | `note,omitempty` | 核准附註 |

**語義**：quorum 按項逐票記錄（`access_request_min_approvals` 政策）。核准數達門檻的那一票才觸發該項
CAS 轉 approved 並建立其 ticket；整單仍有 pending 項時維持 pending（`AccessRequest.ApproverID`＝補齊門檻的最終核准人）；記錄不可變（無軟刪無更新），
拒絕/撤回/逾時終態下已存在的票留存供稽核。

---

### 33. OIDCProvider（OIDC 身分提供者設定）

**表名**: `oidc_providers`
**檔案**: `backend/internal/model/oidc_provider.go`
**建表方式**: baseline（`baseline_schema_identity.go`），含 `idx_oidc_providers_identity_domain`
＝`(issuer, client_id) WHERE deleted_at IS NULL`（partial 為必要——身分域建後不可變，但軟刪後須允許同 tuple 重建）
＋增量 `20260908_group_role_mapping` 加 `groups_claim` 與宣告對應三欄（四欄皆 `varchar(64)` 可空、無預設）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` / `UpdatedAt` | time.Time | - | `created_at` / `updated_at` | 時間戳 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `Name` | string | `size:100;not null` | `name` | 管理端與登入頁顯示名（使用者看到的按鈕文字） |
| `Issuer` | string | `size:500;not null` | `issuer` | OIDC 簽發者 URL；endpoint 由執行期 discovery 解析，**不落庫** |
| `ClientID` | string | `size:255;not null` | `client_id` | 用戶端識別；與 `Issuer` 同為身分域組成，**建後不可變**（服務層強制） |
| `ClientSecretEnc` | string | `type:text` | `-` | 用戶端密鑰（信封加密）。**write-only**：任何讀取回應皆不含此欄 |
| `Scopes` | string | `size:255;not null;default:'openid profile email'` | `scopes` | 授權請求 scope（空白分隔）；服務層強制注入 `openid`，附加項限允許清單，未知 scope 於設定時即拒絕 |
| `AdmissionMode` | AdmissionMode | `size:32;not null;default:'prebound_only'` | `admission_mode` | 准入模式（見下）；出廠 `prebound_only`（不自動供應，fail-close） |
| `AdmissionRules` | string | `type:text` | `admission_rules` | 准入規則集（JSON）。規則鍵封閉、未知鍵於 CRUD 即拒絕；跨規則 AND、清單內 OR；claim 缺失／型別不符一律不匹配 |
| `ForceShared` | *bool | `column:force_shared` | `force_shared,omitempty` | 管理者的收緊意圖（三值：nil＝未表態、true＝強制視為共用身分域）。**刻意用 `*bool` 且不加 `default` tag**——帶 default tag 的 bool 欄位顯式寫 false 會被 DB default 覆寫，三值語義必須用指標表達 |
| `AuthEpoch` | int | `not null;default:0` | `auth_epoch` | **provider 級**憑證世代（單調遞增）。停用與 secret 輪替時推進，**重新啟用不回退**（使「停用後短時間重新啟用」不會復活攻擊者手上的既簽憑證） |
| `Enabled` | bool | `not null;default:false` | `enabled` | 啟用狀態；停用即觸發全面失效流程（推進世代 → 撤 refresh → 拒既簽 access → 終斷協議連線與唯讀訂閱） |
| `GroupsClaim` | string | `size:64` | `groups_claim` | 群組資訊取自哪個宣告。**空值＝此 provider 的群組映射關閉**（登入路徑不做群組解析、不重算角色）。**刻意無預設值**——各家的鍵名由設定決定，猜一個的失敗方向是拿別的宣告當群組看待。由增量 `20260908_group_role_mapping` 加欄 |
| `UsernameClaim` | string | `size:64` | `username_claim` | 帳號名取自哪個宣告；空值沿用系統預設 `preferred_username`。同 migration |
| `EmailClaim` | string | `size:64` | `email_claim` | 電子郵件取自哪個宣告；空值沿用系統預設 `email`。同 migration |
| `DisplayNameClaim` | string | `size:64` | `display_name_claim` | 顯示名取自哪個宣告；空值沿用系統預設 `name`。同 migration |

**宣告對應四欄的空值語義**：四欄可空且**空值即現行行為**——未設定的部署與這四欄出現之前逐字相同，
這是加設定而不是改預設。請求端一律以指標型別表達三態：未帶該鍵＝本次不動這一欄，
帶空字串＝清回未設定；用值型別的話「清回未設定」與「沒送這一欄」同形，管理者就再也關不掉
一條設過的映射。宣告名的驗證在服務層（去頭尾空白、長度上限 64、不得含空白、**不折疊大小寫**）。

**群組宣告名與 `groups` scope 是一組**：多數提供者要在授權請求帶 `groups` scope 才會發出群組宣告
（附加 scope 允許清單因此含 `groups`）。設了宣告名卻沒帶該 scope 時，宣告缺席會被判為空集合，
症狀是規則列在頁上、狀態是啟用、卻沒有人拿到角色。系統對這一格的處置是**警告加確認、不阻擋**：
儲存時未確認即以機器碼回拒，確認後放行並留痕，狀態彙總亦回同一個警告。
例外是 issuer 主機為 `login.microsoftonline.com`（Microsoft Entra ID）的列：Entra 的群組宣告由其權杖設定決定，
且它不接受名為 `groups` 的 scope（帶了會使登入被拒），故儲存不要求確認、狀態彙總也不回此警告。

**准入模式常數**:
```go
type AdmissionMode string
const (
    AdmissionPreboundOnly AdmissionMode = "prebound_only"  // 僅允許已綁定外部身分者登入；不自動供應（出廠預設）
    AdmissionJITWithRules AdmissionMode = "jit_with_rules" // 允許自動供應，但每次認證都須通過 admission_rules
)
```

**索引**:
- `idx_oidc_providers_identity_domain`：`(issuer, client_id) WHERE deleted_at IS NULL`。
  partial 是必要的——身分域欄位建後不可變，但 provider 軟刪後應允許以同一 tuple 重建，全表唯一會使該路徑不可達。

**設計說明**:
- **身分域不可變**：外部身分以 `(issuer, client_id, subject)` 為鍵，變更任一即等同換身分域。
  Entra 的 `sub` 為 per-application pairwise（官方明載），換 `client_id` 後同一人會拿到不同 subject，
  故此約束是硬需求而非潔癖。
- **生命週期為原地治理**：secret 輪替、停用／重新啟用、改顯示名皆原地更新；有外部身分關聯者不可刪除（服務層回 409），僅能停用。
- **effective issuer kind 不持久化**，每次以固定優先序現算：
  內建共用清單 > `force_shared` > 部署層 `OIDC_DEDICATED_ISSUERS` > 未知（一律視為共用，fail-close）。
- **安全紅線**：`client_secret_enc` 必須登記於 `service.envelopeMigrationTargets`——
  該清單同時驅動 DEK 輪替重加密與退役金鑰銷毀前的引用掃描，漏登會使銷毀前掃描看不見本表密文而誤判零引用
  （AST 守衛 `envelope_targets_guard_test.go` 強制）。
- **授權關鍵欄位一律現查 DB**（`enabled`／`auth_epoch`／`admission_*`／issuer kind），
  不得讀程序快取——可快取者僅限 discovery/JWKS/verifier。

---

### 34. UserExternalIdentity（使用者外部身分關聯）

**表名**: `user_external_identities`
**檔案**: `backend/internal/model/user_external_identity.go`
**建表方式**: baseline（`baseline_schema_identity.go`），含 `idx_user_external_identities_domain`
＝`(issuer, client_id, subject) WHERE deleted_at IS NULL`（鍵非 `provider_id`——provider 列的生命週期不應決定使用者能否登入）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` / `UpdatedAt` | time.Time | - | `created_at` / `updated_at` | 時間戳 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `UserID` | uint | `not null;index` | `user_id` | 所屬使用者 |
| `ProviderID` | uint | `index` | `provider_id` | **當前設定載體，非身分域鍵**；provider 軟刪後以同 tuple 重建時，身分仍可經三元組查回，此欄於下次登入修正指向 |
| `Issuer` | string | `size:500;not null` | `issuer` | 身分域三元組之一 |
| `ClientID` | string | `size:255;not null` | `client_id` | 身分域三元組之一 |
| `Subject` | string | `size:255;not null` | `subject` | IdP 的 `sub`。非空、長度上限、**原值大小寫敏感比對、不做任何正規化**——空 subject 會使第一個異常 token 吸附該 provider 後續全部異常 token |
| `ClaimUsername` | string | `size:255` | `claim_username` | IdP 自報 `preferred_username` 的**快照**（回訪更新） |
| `ClaimEmail` | string | `size:255` | `claim_email` | IdP 自報 email 的快照；**僅保存已驗證的 email**，未驗證則留空 |
| `LastLoginAt` | *time.Time | - | `last_login_at,omitempty` | 最近一次經此身分登入的時間 |

**索引**:
- `idx_user_external_identities_domain`：`(issuer, client_id, subject) WHERE deleted_at IS NULL`。

**設計說明**:
- **身分域鍵為 `(issuer, client_id, subject)` 而非 `provider_id`**——身分歸屬於「issuer＋client_id」這個外部事實，
  不是我方 provider 列的識別碼。以代理鍵當身分域會使 admin 誤刪重建 provider 後全體使用者被鎖出
  （新 `provider_id` 使既有身分全數未命中，繼而撞名被拒）。登入查找一律以三元組為準。
- **claim 快照與 `users` 本體刻意分離**：本體是授權主體識別（授權綁定、稽核歸屬皆依它），回訪不得改寫；
  快照則是 IdP 現況的觀測值。快照內容**完全由外部控制**（低權使用者可把自己的 `preferred_username` 設為 `admin`），
  故 UI 顯示時必須標示為「身分提供者自報值」並與本地使用者名稱分欄，不得混排。

---

### 35. OIDCFlowState（登入流程狀態）

**表名**: `oidc_flow_states`
**檔案**: `backend/internal/model/oidc_flow.go`
**建表方式**: baseline（`baseline_schema_identity.go`），含 `expires_at` 索引（清理排程與容量上限判定依賴之）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `State` | string | `primarykey;size:64` | `-` | 隨機值，同時為主鍵 |
| `Nonce` | string | `size:64;not null` | `-` | id_token 的 nonce 比對值 |
| `PKCEVerifier` | string | `size:128;not null` | `-` | PKCE code_verifier |
| `ProviderID` | uint | `not null;index` | `provider_id` | 發起的 provider |
| `AuthEpoch` | int | `not null;default:0` | `-` | 簽發當下的 provider 世代；callback 比對現行值，涵蓋「begin 之後、callback 之前 provider 被停用（並可能已重新啟用）」的窗口 |
| `BindingHash` | string | `size:64;not null` | `-` | 發起端瀏覽器 secret 的 SHA-256 |
| `RedirectNext` | string | `size:255` | `-` | 登入後導向目標；限同源相對路徑且須符合既有路由白名單，於 begin 時即驗證 |
| `ExpiresAt` | time.Time | `not null;index` | `-` | 到期時間 |
| `CreatedAt` | time.Time | - | `-` | 建立時間 |

**設計說明**:
- 本系統無 server-side session（純 JWT），故 state/nonce/PKCE verifier 落庫。
- **一次性消費**：callback 以 state 查表並於單一原子操作中「僅在未過期時取用並失效」——
  過期記錄即使清理排程尚未執行亦須拒絕（排程延遲不得擴大有效窗口）。
- **`BindingHash` 是瀏覽器綁定**：DB 保存 state 只證明「伺服器簽發且未用過」，不證明 callback 發生在發起的瀏覽器。
  攻擊者可自行發起流程、以自己的 IdP 帳號完成授權但攔住 callback，再把該 URL 交給受害者——
  state/nonce/PKCE 全部有效，受害者會被登入攻擊者帳號（login CSRF），其後操作與稽核全歸屬錯誤。
  故發起端產生 secret 存 sessionStorage，begin 只送其雜湊，兌換時須提出原文。
- **刻意不帶使用者憑證世代**：begin 階段尚未認證、不知使用者是誰；使用者世代自 callback 簽發的 login ticket 起才進入憑證鏈。
- 全表容量上限與 per-IP 限流：防未認證洪水佔滿（本地登入路徑不受影響，為刻意取捨）。

---

### 36. OIDCLoginTicket（callback → SPA 交棒憑證）

**表名**: `oidc_login_tickets`
**檔案**: `backend/internal/model/oidc_flow.go`
**建表方式**: baseline（`baseline_schema_identity.go`），含 `expires_at` 索引（清理排程與容量上限判定依賴之）

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `TokenHash` | string | `primarykey;size:64` | `-` | 交棒憑證的 SHA-256，同時為主鍵（**明文不落庫、不進日誌**） |
| `UserID` | uint | `not null;index` | `-` | 已完成身分對應的使用者 |
| `ProviderID` | uint | `not null;index` | `-` | 認證來源 provider |
| `AuthEpoch` | int | `not null;default:0` | `-` | 簽發當下的 provider 世代 |
| `CredEpoch` | int | `not null;default:0` | `-` | 簽發當下的使用者世代；與 `AuthEpoch` 兌換時**並列比對**，兩者缺一即留下該類憑證的復活窗口 |
| `AuthMethod` | string | `size:32;not null` | `-` | 本次認證方式，隨會話全鏈傳遞（決定密碼類 gate 是否適用、稽核標註） |
| `FlowBindingHash` | string | `size:64;not null` | `-` | 自 flow state 承接的瀏覽器綁定雜湊 |
| `RedirectNext` | string | `size:255` | `-` | 已驗證的登入後導向目標；兌換成功後回傳給 SPA，**不得於兌換階段重新採信前端提交值** |
| `BindingFailures` | int | `not null;default:0` | `-` | 綁定不符的累計次數；以單一條件式 UPDATE 原子遞增，達三次即作廢，與成功兌換互斥 |
| `ExpiresAt` | time.Time | `not null;index` | `-` | 到期時間 |
| `CreatedAt` | time.Time | - | `-` | 建立時間 |

**設計說明**:
- callback 是瀏覽器對後端的 GET，無法直接回傳 JSON 形式的登入回應；而把 token 放進 URL query
  會落入瀏覽器歷史與反向代理日誌。故 callback 完成全部驗證後產生本憑證，以 **URL fragment** 交給 SPA
  （fragment 不送伺服器），SPA 讀取後立即以 `history.replaceState` 抹除，再經 exchange 端點
  換取與一般登入完全同形的回應（含 MFA 分支）。
- **綁定不符時不消耗但累計失敗次數**，達三次作廢——「消耗」與「請回到原分頁重試」互斥
  （ticket 已被落錯的分頁消耗掉就救不回來）。

---

### 36b. LDAPDirectory（LDAP 目錄設定）

**表名**: `ldap_directories`
**檔案**: `backend/internal/model/ldap_directory.go`
**建表方式**: baseline（`baseline_schema_identity.go`）＋增量 `20260908_group_role_mapping` 加 `attr_group` 欄。單列不變式由**兩者並用**承載：
inline `CONSTRAINT ldap_directories_singleton_check CHECK (singleton = 1)` 鎖死值域，
＋ `idx_ldap_directories_singleton`＝`UNIQUE (singleton) WHERE deleted_at IS NULL`（partial，軟刪列不佔位、刪除後可重建）。
**CHECK 不可省**：單靠唯一索引只禁止相同值重複，`singleton=1` 與 `singleton=2` 仍可並存。
兩者皆為具名斷言——索引釘在 `baseline_parity_pg_test.go` 的 `baselineStructuralAssertions`（`pg_get_indexdef` 逐字比對），
CHECK 釘在同檔的 `baselineCheckConstraints`

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `Singleton` | int | `not null;default:1` | `-` | 單列守衛欄；恆為 1，由 CHECK 與 partial unique index 保證。不對外暴露——它是 schema 層的不變式載體，非業務欄位 |
| `Name` | string | `size:100;not null;default:''` | `name` | 管理端顯示名 |
| `URL` | string | `size:500;not null;default:''` | `url` | 目錄伺服器位址；僅接受 origin 形狀 `ldap[s]://host[:port]` |
| `BindDN` | string | `size:500;not null;default:''` | `bind_dn` | service bind 帳號 DN |
| `BindPasswordEnc` | string | `type:text;not null;default:''` | `-` | service bind 密碼（信封加密）。**write-only**：讀取回應改回 `has_bind_password` 布林旗標 |
| `BaseDN` | string | `size:500;not null;default:''` | `base_dn` | 使用者搜尋起點 |
| `UserFilter` | string | `size:500;not null;default:''` | `user_filter` | 使用者搜尋 filter；`%s` 佔位恰一次且不得位於 OR／NOT 之下 |
| `AttrEmail` | string | `size:100;not null;default:''` | `attr_email` | 電子郵件屬性名 |
| `AttrFullName` | string | `column:attr_fullname;size:100;not null;default:''` | `attr_fullname` | 顯示名屬性名。**DB 欄名刻意為 `attr_fullname`**（與 env 鍵 `LDAP_ATTR_FULLNAME` 同形），非 GORM 預設的 `attr_full_name` |
| `AttrGroup` | string | `column:attr_group;size:100;not null;default:''` | `attr_group` | 群組成員資格屬性名（例：`memberOf`）。**空字串＝本部署不依外部群組決定角色**：登入路徑不向目錄索取這個屬性，也不動任何角色列。**不列入啟用態必填集**——既有部署升級後這一欄必然是空的，變成必填等於讓一次升級把所有目錄使用者擋在門外。由增量 `20260908_group_role_mapping` 加欄，DB 側為 `varchar(100) NOT NULL DEFAULT ''` |
| `SkipTLSVerify` | bool | `not null;default:false` | `skip_tls_verify` | 跳過 TLS 憑證驗證；傳輸安全框架視為一級風險項（`RiskLDAPSkipVerify`） |
| `Enabled` | bool | `not null;default:false` | `enabled` | 啟用狀態；停用即等同「LDAP 未設定」語義（登入路徑不撥號） |

**設計說明**:
- **帶 id 的資料列而非單列固定表**：未來多目錄只需解除單列限制＋補身分歸屬，不需 schema 重做。
- **安全紅線**: `bind_password_enc` 須登記於 `envelopeMigrationTargets` 與 `cipher_refs.go`
  （AST 守衛 `envelope_targets_guard_test.go` 強制）。
- env→DB 的一次性 seed 需要 codec（段 2 才存在），故走 post-unseal 佇列；
  其執行期冪等標記 `20260804_ldap_env_seeded` 借用 `schema_migrations` 表存放，
  由 `runtimeMarkerVersions`（`migrations.go` 的宣告處）自 fail-close 判定中扣除。

---

## Migration 版本一覽

**現行 migration 共七十五條**：baseline 一條，其後的增量七十四條
（`backend/internal/database/migrations.go` 的 `migrations` 陣列，依序執行）：

| 版本 | 內容 | Down |
|---|---|---|
| `20260816_schema_baseline` | 建立整個 schema（46 張表、26 條外鍵、116 條索引，共 188 條無條件 DDL）＋種入 12 條內建告警規則。呼叫端把它與 `schema_migrations` 的版本記錄包在單一交易內，PostgreSQL 的 DDL 可交易，故全成或全不成，不會留下半套 schema | **一律回拒絕錯誤**（`refuseBaselineRollback`）。baseline 建的是整個 schema，「回滾」它等於刪掉全部使用者、資產、授權與稽核證據——一個看起來像回滾入口、實際是資料庫毀滅按鈕的東西比沒有入口更危險。退路是還原備份 |
| `20260824_audit_export_jobs` | 建 `audit_export_jobs` 表（1 建表 ＋ 3 索引，含 1 條部分唯一索引；見第 42 節）。**baseline 之後的首條增量 migration**——純新表、無加密欄、無回填，在全新庫（baseline → 本條）與既有庫（僅本條）上收斂同形。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `DROP TABLE audit_export_jobs`（`rollbackAuditExportJobs`）。純狀態表，證據不在其中，可棄可逆 |
| `20260825_evidence_offsite` | 離機儲存：建 `offsite_profiles` 設定世代表（含信封加密憑證欄與兩條具名 CHECK；見第 44 節）與 `offsite_objects` 保管帳冊（見第 45 節），建 5 條索引，並對 `sessions` 與 `audit_export_jobs` 各加 `offsite_object_id`／`offsite_status` 兩欄、對 `sessions` 建 2 條部分索引。**兩張表同一條 migration**：帳冊的 `storage_generation_id` 是指向世代表的邏輯外鍵，分兩條會產生「帳冊已存在而世代表尚未存在」的中間形狀，該形狀下的世代連續性健檢無法判讀。**加密欄無資料回填**——`credentials_enc` 由管理介面寫入，或由 post-unseal 佇列的 env seed 寫入（見下），故 migration 本身不需要 codec。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackEvidenceOffsite`：反序 DROP 兩條 `sessions` 索引 → 四個加欄 → `DROP TABLE offsite_objects` → `DROP TABLE offsite_profiles`。**回退是資料追蹤不可逆**：drop 帳冊即失去「哪個錄影的遠端副本在哪個 bucket、哪個 key、上傳當下的 SHA-256 是多少」，drop 世代表更失去「哪個物件要用哪組憑證取回」的對應；**遠端物件不隨回退消失**（產品從不刪遠端），故回退後那些物件成為孤兒。回退前須 `pg_dump --data-only -t offsite_objects` 匯出清冊與備份集同保管，重新升級時先還原清冊即零重傳（程序見 `docs/ops/upgrade-sop.md` §4） |
| `20260826_source_ip_forensics` | 來源位址追查：`ALTER TABLE users ADD COLUMN allowed_cidrs text NOT NULL DEFAULT ''`、建 `user_source_ips` 表（見第 43 節）、建 `idx_sessions_client_ip_start` 與 `idx_user_source_ips_ip_seen` 兩索引、重建 `command_alerts_kind_check` 使 `kind` 值域含 `new_source_ip`，最後**冷啟動回填**（自 `sessions` 全史與 `audit_logs` 登入成功列合併，使部署當下已見的位址不觸發告警）。**Up 為純加法**：不刪不改任何既有資料列 | `rollbackSourceIPForensics`：反序 DROP 兩索引 → `DELETE FROM command_alerts WHERE kind = 'new_source_ip'` → 還原舊 CHECK → `DROP TABLE user_source_ips` → `DROP COLUMN allowed_cidrs`。**銷毀資料、開發庫限定**：丟掉整份已見位址基準與每位使用者的來源限定，再次 Up 後清單為空（來源限制靜默消失）、基準為空（全部位址重新判為新）。**生產回退＝部署回舊版映像並還原升級前備份**（見 `docs/ops/upgrade-sop.md` §4） |
| `20260826_db_query_console` | 查詢主控台：`assets.allowed_databases`（見第 3 節）、`sessions.db_console`（第 5 節）、`session_commands` 十一個結果事實欄＋三條 CHECK＋三個部分索引（第 8 節），共 19 條 DDL。`sessions.end_reason` 增列兩個值（`target_closed`／`slow_consumer`）——該欄無 CHECK，**故無 DDL**。**Up 為純加法**：加欄皆帶 DEFAULT 或可空，無資料轉換、無回填；三條 CHECK 與三個部分索引建在既有的 `session_commands` 上，依 PostgreSQL 的一般行為，這兩類語句需掃描該表的既有列，耗時可能隨其列數增加。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackDBQueryConsole`：反序 DROP 三索引 → 三條 CHECK → 十一欄 → `sessions.db_console` → `assets.allowed_databases`。**Down 有損、開發庫限定**：刪掉的兩類東西性質不同——`allowed_databases` 是**政策**（管理者設定的執行目標限制，刪了即靜默解除，再次 Up 之後全部資產回到不限制）；十一欄是**稽核證據**（每個執行單位的終態、目標庫、事件識別），刪了沒有第二個來源可補，轉錄錄影是自同一事件派生的閱讀面而不是事實來源。**生產回退＝部署回舊版映像並還原升級前備份**（見 `docs/ops/upgrade-sop.md` §4），而該備份必須含 `session_commands` 全表 |
| `20260903_security_policies_value_text` | 登入前告示的前置：`ALTER TABLE security_policies ALTER COLUMN value TYPE text`（見第 17 節），共 1 條 DDL，不建表、不加欄、不加索引或約束。政策值一律以字串存放，既有鍵全是整數、布林與短枚舉，128 位元組夠用；文字型政策鍵（上限二千個 Unicode 字元、可含換行）放不進去。**放寬欄位而非另立一張表**，是為了讓文字鍵直接沿用政策機制既有的批次原子、變更稽核、快取與錯誤碼。**Up 為純型別放寬、無資料回填**：存量列原值不動；依 PostgreSQL 的一般行為，`varchar(128)` → `text` 屬不需重寫表的相容擴張，耗時通常與存量無關。本語句**不列入** `schemaDDLStatements()`——該清單的解析器只認 CREATE TABLE 與 ADD COLUMN（欄名層級的比對），型別改動屬第 2 層 parity 的射程，而第 2 層以「baseline ＋依序跑完全部增量」建庫，本條自然涵蓋其中 | `rollbackSecurityPoliciesValueText`：收窄回 `character varying(128)`。**開發庫限定**：存量值若已超過 128 位元組，資料庫直接報錯並使整個交易回滾，故不另寫前置檢查。**生產回退＝部署回舊版映像並還原升級前備份**（見 `docs/ops/upgrade-sop.md` §4） |
| `20260903_rotation_evidence_report` | 輪替證據報告的資料層：`asset_accounts.credential_group`（可空，加 `(credential_group)` 索引；見第 3b 節）、`change_secret_plans.max_age_days`（`bigint NOT NULL DEFAULT 0`；第 15 節）、`audit_export_jobs.kind`（`varchar(32) NOT NULL DEFAULT 'evidence_bundle'`，加 `(kind, status)` 索引；第 42 節），並建新表 `rotation_report_schedules` 與其名稱唯一索引（第 46 節），共 7 條 DDL。**Up 為純加法**：加欄都帶預設或可空，無資料轉換、無回填；兩條索引建在既有的 `asset_accounts` 與 `audit_export_jobs` 上，依 PostgreSQL 的一般行為需掃描該表的既有列，耗時可能隨其列數增加。`kind` 的存量列以 default 回填為 `evidence_bundle`——本欄出現之前這張表只承載證據包，回填值即其實際語義。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackRotationEvidenceReport`：反序 DROP 名稱索引 → `DROP TABLE rotation_report_schedules` → `(kind, status)` 索引 → `kind` 欄 → `max_age_days` 欄 → 群組索引 → `credential_group` 欄。**Down 有損、開發庫限定**：`credential_group` 是系統推導出的共用憑證標示（刪了即消失，再次 Up 之後全部回到未歸組，且不回溯補登）；`max_age_days` 是政策設定（刪了即靜默解除，全部計劃回到沿用全域）；排程表整張刪除即失去全部排程定義；`kind` 刪除後兩種產物混在同一個列表裡而無從分辨，下載授權的種類分支一併失效。**生產回退＝部署回舊版映像並還原升級前備份**（見 `docs/ops/upgrade-sop.md` §4） |
| `20260904_windows_local_account_rotation` | Windows 本機帳號改密的資料層：`assets` 加六個改密通道側車欄（`rotation_channel varchar(16) NOT NULL DEFAULT ''`、`winrm_scheme varchar(8)`、`winrm_port bigint`、`winrm_tls_mode varchar(16)`、`winrm_ca_cert text`、`rotation_ssh_port bigint`；見第 3 節），共 6 條 `ADD COLUMN`，不建表、不加索引或約束。**Up 為純加法**：`rotation_channel` 預設空字串而非回填實值（空＝依協定推導，升級後既有列行為與升級前逐項相同），其餘五欄可空，無資料轉換、無回填；依 PostgreSQL 的一般行為，帶常數預設或可空的加欄不重寫表，耗時通常與存量無關。**六個具名欄而不是一個 JSON 設定欄**：既有 per-protocol 側車（RDP 傳輸安全、DB TLS、VNC SFTP）全是具名欄，值域受控、SQL 層可查、schema parity 守衛看得見；它承載的是「憑證要送到哪裡、用不用 TLS」，正是最不該只有應用層知道形狀的值。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackWindowsLocalAccountRotation`：反序 DROP 六欄。**Down 有損、開發庫限定**：六欄刪除即失去全部改密通道設定（含上傳的 CA 憑證），再次 Up 之後所有資產回到「未設定」而由協定推導——**rdp 資產從此不再改密且不會有任何提示**。**生產回退＝部署回舊版映像並還原升級前備份**（見 `docs/ops/upgrade-sop.md` §4） |
| `20260905_account_batch_rotation` | 以帳號為主軸的批次改密的資料層：建新表 `change_secret_batches` 與其 `(username)` 索引（第 47 節）、`change_secret_records.batch_id`（`bigint NOT NULL DEFAULT 0`，加 `(batch_id)` 索引；第 16 節）、`change_secret_candidates.batch_id`（同型）與 `shared_group`（`varchar(36)` 可空；第 16b 節），共 6 條 DDL。**Up 為純加法**：加欄都帶預設或可空，無資料轉換、無回填；`(batch_id)` 索引建在既有的 `change_secret_records` 上，依 PostgreSQL 的一般行為需掃描該表的既有列，耗時可能隨其列數增加。`batch_id` 的存量列以 default 回填為 0——本欄出現之前這兩張表只承載計劃的記錄與候選，回填值即其實際語義。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackAccountBatchRotation`：反序 DROP `shared_group` → 候選的 `batch_id` → 記錄的 `(batch_id)` 索引與欄 → 批次表的索引 → `DROP TABLE change_secret_batches`。**Down 有損、開發庫限定**：刪表即失去全部批次的彙總計數與發起者；刪欄即失去記錄與候選的來源辨識（再次 Up 之後全部回到「來自計劃」）。**生產回退＝部署回舊版映像並還原升級前備份**（見 `docs/ops/upgrade-sop.md` §4） |
| `20260906_credential_library` | 帳號憑證庫的資料層：建四張新表（`credentials`、`credential_secret_versions`、`credential_rotations`、`credential_rotation_members`）與其索引、`asset_accounts` 加 `credential_id`／`effective_version_id`、`change_secret_plans` 加 `target_kind`／`target_credential_id`、`change_secret_records` 與 `change_secret_candidates` 各加三個憑證快照欄，並在同一交易內把既有帳號列的內嵌密文**轉為專用憑證**（每筆存活帳號各得一筆專用憑證，持有密文者另建其第 1 版；密文原樣搬、不解密重加密。所屬資產已軟刪的遺留帳號列同樣建憑證與第 1 版，再於同一交易把帳號列與憑證一併軟刪，憑證庫不顯示、密文版本保留；日誌分項報存活與隨已移除資產一併移除的筆數）。次序寫死：存量搬移之後才卸除 `credential_id` 的暫時 DEFAULT 並建 `(asset_id, credential_id)` partial unique——回填前全部存量列的 `credential_id` 都是 0，先建索引必然撞鍵。**重跑語義是失敗即整交易回滾、修正後可再跑一次**，不是冪等。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackCredentialLibrary`：反序 DROP 掛載唯一索引 → 三張改密表的加欄 → `asset_accounts` 兩欄 → 四張新表與其索引。**Down 有損、開發庫限定**：刪四張表即失去全部共用憑證關係與密文版本歷史，`asset_accounts` 兩欄刪除後「這台用哪筆憑證、就位在哪一版」無來源可還原，存量搬移沒有反向。**生產沒有回滾入口**：回退＝部署回舊版映像並還原升級前備份（見 `docs/ops/upgrade-sop.md` §4） |
| `20260906_credential_library_contract` | 收縮：卸下已無讀寫面的過渡欄與索引——`asset_accounts.password_enc`／`private_key_enc`（登入秘密的落點已改為 `credential_secret_versions`，兩欄自存量搬移之後零讀者，**同時自 `envelopeMigrationTargets` 除名**）、`change_secret_candidates.shared_group`、`change_secret_batches.shared_group`（共用關係的真相已是憑證本體）、`idx_asset_accounts_credential_group`，共 5 條 DDL。**自成一條版本而非併入前一條**：前一條已套用於開發庫，同檔追加語句不會再執行，會留下「程式碼宣告已收縮、資料庫仍有舊欄」的落差。**`asset_accounts.credential_group` 刻意留著**（見第 3b 節）。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackCredentialLibraryContract`：反序把四欄的空殼與群組索引加回來。**Down 有損、開發庫限定**：**不還原任何資料**，卸下的四欄在卸下當下即失去內容，再次 Up 之後全部回到空值。**生產沒有回滾入口**：回退＝部署回舊版映像並還原升級前備份（見 `docs/ops/upgrade-sop.md` §4） |
| `20260908_role_state_checkpoint` | 角色指派納入檢查點的資料層：`audit_checkpoints` 加四個可空欄（`role_state_hash varchar(64)`、`role_state_snapshot text`、`role_state_count bigint`、`role_state_reconciled boolean`；見第 37 節），共 4 條 `ADD COLUMN`，不建表、不加索引或約束。**Up 為純加法**：四欄皆可空、無資料轉換、無回填；依 PostgreSQL 的一般行為，可空加欄不重寫表，耗時通常與存量無關。**既有檢查點留空即代表「該段不涵蓋角色指派」**，這是誠實的表述而非缺漏——回填一份「現在的」快照到過去的檢查點，等於替歷史簽下一個當時沒簽過的主張。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackRoleStateCheckpoint`：反序 DROP 四欄。**Down 有損、開發庫限定**：四欄刪除即失去全部檢查點的角色指派快照，其後所有檢查點回到不涵蓋角色指派，再次 Up 之後要等下一次封章才重新有基準。**生產回退＝部署回舊版映像並還原升級前備份**（見 `docs/ops/upgrade-sop.md` §4） |
| `20260908_group_role_mapping` | 外部群組對角色映射的資料層，共 **20 條 DDL**：`user_roles` 加 `source`（`varchar(16) NOT NULL DEFAULT 'manual'`；見第 2b 節）、建 `group_role_mappings`（含來源恰一的 CHECK `chk_group_role_mapping_source`；第 52 節）與 `user_role_mappings`（複合主鍵含通道；第 53 節）兩張表、`ldap_directories` 加 `attr_group`、`users` 加群組觀測快照三欄、`oidc_providers` 加 `groups_claim` 與宣告對應三欄，再加 6 條外鍵與 3 條索引（1 條軟刪索引 ＋ 2 條排除軟刪列的部分唯一索引）。**Up 為純加法**：加欄皆帶預設或可空，無資料轉換、無回填，外鍵與索引只建在兩張新表上；依 PostgreSQL 的一般行為，耗時通常與存量無關；`source` 的存量列以 default 回填為 `manual`——本欄出現之前全部角色列都是管理者指派的，回填值即其實際語義。**四個空值欄一律代表「未設定＝行為不變」**（`attr_group` 與 `groups_claim` 空＝不依外部群組決定角色，宣告對應三欄空＝走現行解析），故既有部署升級後行為逐字不變。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackGroupRoleMapping`：反序 DROP 快照三欄 → 宣告四欄 → `DROP TABLE user_role_mappings` → `DROP TABLE group_role_mappings` → `attr_group` → `user_roles.source`。**Down 有損，且部分損失不可還原**：（一）`group_role_mappings` 的規則是管理者逐條設定的，系統沒有第二個地方存著它們，**回退前須自行備份**；（二）`user_roles.source` 卸下後「哪些角色是管理者指派的、哪些只是外部群組給的」永久消失，全部角色列回到不分來源的舊語義，本地管理員計數會重新把僅由映射取得管理員角色的帳號計入；（三）`user_role_mappings` 的列一併消失，可由下一次登入重算重建，但要等到當事人下一次登入；（四）快照三欄與四個宣告／屬性欄還原為未設定，無損。**生產沒有回滾入口**：回退＝部署回舊版映像並還原升級前備份（見 `docs/ops/upgrade-sop.md` §4） |
| `20260909_policy_groups` | 政策組與合規對照的資料層，共 **5 條 DDL**：建 `policy_groups`（主鍵為組代號；第 54 節）、`policy_clauses`（複合主鍵 `(group_code, clause_no)`；第 55 節）、`policy_clause_controls`（第 56 節）與 `policy_clause_annotations`（複合主鍵 `(group_code, clause_no)`；第 57 節）四張表，加一條唯一索引 `idx_policy_clause_controls_group_key`＝`(group_code, policy_key)`。**Up 為純建表**：不動任何既有表、不加欄、不回填、無資料轉換，耗時與存量無關；既有部署升級後行為逐字不變，四張表在內建組種子寫入之前是空的。**四張表之間刻意無外鍵**：條文與要求以組代號掛靠、備註以（組代號，條號）掛靠，連帶清除由寫入端的單一交易保證並有測試釘住；備註表更不指向條文列，因為條文會因升級被標記移除而備註必須活得比它久。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackPolicyGroups`：反序 DROP 唯一索引 → `policy_clause_annotations` → `policy_clause_controls` → `policy_clauses` → `policy_groups`。**Down 有損且損失不可還原、開發庫限定**：四張表整個消失。內建組的內容可由下一次啟動的種子重建，但**機構自建的政策組、自建條文、全部備註與人工確認記錄沒有第二個地方存著**，回退即永久遺失，故回退前須自行匯出。**生產沒有回滾入口**：回退＝部署回舊版映像並還原升級前備份（見 `docs/ops/upgrade-sop.md` §4） |
| `20260913_kek_topology` | 建單列表 `kek_topologies`（第 58 節），共 **2 條 DDL**：建表（含 CHECK `kek_topologies_singleton_check`）＋唯一索引 `idx_kek_topologies_singleton`，兩道合起來才保證單列。存委託模式的**非秘密**拓撲（服務商、保管處位址、Transit 金鑰名、AppRole 角色識別、服務區域）與課責欄 `updated_by`；全部欄位明文，秘密不入本表。純建表，不動既有表、無回填 | `rollbackKEKTopology`：`DROP TABLE kek_topologies`。**Down 有損**：拓撲設定沒有第二處存放，回退後須重新以介面設定，或回到舊版以 `.env` 的 `KEK_KMS_REGION`／`KEK_VAULT_ADDR`／`KEK_VAULT_ROLE_ID` 為準。**生產沒有回滾入口**：回退＝部署回舊版映像並還原升級前備份（見 `docs/ops/upgrade-sop.md` §4） |
| `20260921_alert_rule_direction` | `alert_rules` 加 `direction`（`varchar(10) NOT NULL DEFAULT 'input'`）與值域 CHECK `alert_rules_direction_check`（`input`／`output`），共 **2 條 DDL**；既有列以 default 成為 `input`。之後以 `ON CONFLICT (name) DO NOTHING` 種入兩條 output／alert 規則，此時種子共 14 條（終態 16 條，另兩條由 `20260921_agent_subject_rules` 種入） | `rollbackAlertRuleDirection`：反序 DROP CHECK → `direction` 欄。**Down 有損**：規則列仍在，但輸出面規則的方向值沒有第二處存放，再次 Up 無法還原。生產回退＝部署回舊版映像並還原升級前備份 |
| `20260921_agent_audit_actions` | `audit_logs.action` 由 `varchar(20)` 放寬為 `varchar(32)`（1 條 `ALTER COLUMN … TYPE`），容納較長的事件名稱；不改寫資料列。本語句不列入 `schemaDDLStatements()`（同 `20260903_security_policies_value_text`，型別改動屬第 2 層 parity 的射程） | 與 `20260921_identity_agent_principal` 共用 `rollbackIdentityAgentPrincipal`，**一律回拒絕錯誤**，不縮欄 |
| `20260921_identity_agent_principal` | agent 主體的資料層，共 **12 條 DDL**：`users` 加 `kind`（`varchar(16) NOT NULL DEFAULT 'human'`）、`owner_user_id`、`breaker_pending_at`，加 CHECK `users_kind_check`、`users_owner_check` 與外鍵 `fk_users_owner`；建 `agent_tokens`（第 1b 節；表內三條外鍵、`token_hash` 唯一索引與 `user_id` 索引）；`sessions` 加可空的 `agent_token_id`／`access_request_id` 與外鍵 `fk_sessions_agent_token`（`access_request_id` 不設外鍵）。不刪欄、無回填，既有 `users` 列以 default 成為 `human` | `rollbackIdentityAgentPrincipal`：**一律回拒絕錯誤**。保留主體與憑證資料，不支援刪欄回滾 |
| `20260921_principal_integrity` | 重建 `audit_failure_events` 的未結案唯一索引，共 **3 條 DDL**：DROP `idx_failure_events_single_open` 後重建為排除 `principal_state_integrity` 機制的 partial unique（其他機制仍是每機制至多一筆未結案事件），並新增 `idx_failure_events_principal_open`＝該機制以 `cause_params::jsonb->>'table'` 為鍵的 partial unique（每個登記項至多一筆未結案事件）。不加欄、無回填 | 與 `20260921_identity_agent_principal` 共用 `rollbackIdentityAgentPrincipal`，**一律回拒絕錯誤** |
| `20260921_access_request_items` | 多項存取任務的資料層，共 **9 條 DDL**：`access_requests` 加 `executor_user_id`（外鍵 `users`）與 `closed_at`；建 `access_request_items`（第 30a 節）與 5 條一般索引。同一交易內以 `INSERT … SELECT` **為每張未軟刪的既有申請回填一項**（已撤銷、取消或過期者落為 `revoked`，其餘沿用原狀態；`decided_by` 取原 `approver_id`），回填後核對「來源申請數＝插入數＝項數＝涵蓋申請數」，不符即整交易回滾；核對通過後才建 partial unique `access_request_items_pending_unique` | `rollbackAccessRequestItems`：**一律回拒絕錯誤**。回退須先停用應用程式的項讀寫，申請與項的證據保留，不刪表 |
| `20260921_access_request_item_decisions` | 逐項票證與核准的資料層，共 **8 條 DDL**：`access_request_items` 加 `authorization_id`（外鍵 `asset_authorizations`，唯一索引）與 `revoke_note varchar(1000)`；`access_request_approvals` 加 `item_id`（外鍵 `access_request_items`，另建索引），`idx_request_approval_once` 改建為 `(item_id, request_id, approver_id)` 唯一，並新增 `idx_request_approval_legacy_once`＝`item_id IS NULL` 列的 `(request_id, approver_id)` 唯一（第 30a、32 節）。同一交易內**三段存量回填**：項的 `authorization_id`／`revoke_note` 自同資產的原申請複製；其餘已核定項以執行者（無則申請人）、資產與核定時窗比對 `source='ticket'` 的授權，恰好一筆才連結、多筆不猜；既有核准票的 `item_id` 指向與原申請同資產的項 | 與前一條共用 `rollbackAccessRequestItems`，**一律回拒絕錯誤** |
| `20260921_agent_audit_ledger` | agent 稽核帳本的資料層，共 **19 條 DDL**：`sessions` 加主體快照四欄（`actor_kind` 與其 CHECK、`on_behalf_of_user_id`／`owner_user_id` 外鍵 `users`、`revoked_during_session_at`）；`alert_rules` 加 `subject_kind`（`varchar(16) NOT NULL DEFAULT 'all'`）與其 CHECK；`audit_checkpoints` 加帳本區間四個可空欄（`tool_call_id_from`／`tool_call_id_to`／`tool_call_row_count`／`tool_call_agg_hash`）；建 `agent_tool_calls`（五條 CHECK、`(user_id, seq)` 唯一＋兩條索引；第 60 節）、`agent_task_reports`（`(access_request_id, version)` 唯一；第 61 節）、`agent_probe_events`（class CHECK＋一條索引；第 62 節）三張表。無回填，既有列的新欄留 NULL 或取 default | `rollbackAgentAuditLedger`：**一律回拒絕錯誤**。保留全部證據，回退以停用讀寫達成、不刪資料 |
| `20260921_agent_breaker_alert` | `command_alerts.kind` 由 `varchar(20)` 放寬為 `varchar(32)`、`session_id` 改可空、重建 `command_alerts_kind_check` 使值域含 `agent_breaker_tripped`，並新增 CHECK `command_alerts_session_ref`（`session_id` 為空只允許此種告警），共 **5 條 DDL**，無回填 | `rollbackAgentBreakerAlert`：**一律回拒絕錯誤**。保留鑑識記錄，回退以停用讀寫達成 |
| `20260921_agent_visibility_exposures` | 建 `agent_visibility_exposures`（複合主鍵 `(user_id, asset_id)`，無其他索引；第 59 節），共 **1 條 DDL**；不回推升級前的告知紀錄 | `rollbackAgentVisibilityExposures`：**一律回拒絕錯誤**。保留告知證據，回退以停用讀寫達成 |
| `20260921_agent_subject_rules` | **無 DDL**：依 `baseline_seed.go` 的 `builtinAlertRules` 種入 `subject_kind` 為 agent 的兩條 input／block 規則，以 `ON CONFLICT (name) DO NOTHING` 插入，已存在同名規則即保留原列；種子終態 16 條。`subject_kind` 欄由前面的 `20260921_agent_audit_ledger` 建立 | `rollbackAgentSubjectRules`：**一律回拒絕錯誤**。保留規則主體與證據；舊版讀取端須還原升級前備份 |
| `20260922_agent_session_token_name` | `sessions` 加 `agent_token_name varchar(100)` 可空欄，共 **1 條 DDL**；建線當下快照 token 名稱，存量列維持 NULL、不回填 | `rollbackAgentSessionTokenName` 為 **no-op**（回傳成功、不刪欄）：停用靠部署舊版應用，既有快照保留 |
| `20260923_agent_lateral_rule_pattern` | **純資料 migration，無 DDL**：把 `alert_rules` 內名為「Agent 橫向移動阻斷」且 pattern 仍等於 1.11.0 兩個出廠值之一的那一列，改寫為現行 pattern（以整行原文比對、不做 shell 分詞，名稱出現在引數位置也會命中；讀取 `~/.ssh` 這類路徑不再誤觸）並更新 `updated_at`。出廠規則只在建表時以 `ON CONFLICT DO NOTHING` 插種子，既有站點升級時那條 INSERT 不生效，故需要這一條。**pattern 不等於任何歷史出廠值者一律不動**——那是管理員調校過的規則，升級不覆寫站點自己的判斷。新值與兩個歷史值同出 `baseline_seed.go` 的常數，種子與本條不得各抄一份 | `rollbackAgentLateralRulePattern` 為 **no-op**：舊 pattern 是已知的誤判來源，回寫等於把誤觸阻斷裝回去；且此處分不出「本次升級改的」與「管理員升級後自行改回舊值的」，一律回寫會覆蓋後者。退版＝部署回舊版映像並還原升級前備份 |
| `20260924_agent_tool_call_args_retained` | `agent_tool_calls` 加 `args_sealed bytea` 可空欄與 `args_retained boolean NOT NULL DEFAULT false`（第 60 節），共 **2 條 DDL**，無回填；存量列以 default 成為 `false`，即「參數當時整欄遮罩、原文不存在」 | `rollbackAgentToolCallArgsRetained` 為 **no-op**（回傳成功、不刪欄）：應用回退後，證據與既有已簽章的帳本列保留 |
| `20260924_sensitive_reveal_alert` | 重建 `command_alerts_kind_check`，值域加 `sensitive_reveal`，共 **2 條 DDL**（DROP＋ADD CONSTRAINT），不加欄、無回填 | `rollbackSensitiveRevealAlert`：**一律回拒絕錯誤**。保留告警證據，停用改由政策設定達成、不刪記錄 |
| `20260929_notification_channel_min_severity` | `notification_channels` 加 `min_severity character varying(10) DEFAULT 'low' NOT NULL` 與 CHECK `notification_channels_min_severity_check`（`low`／`medium`／`high`；見第 11 節），共 **2 條 DDL**，無回填；既有通道以 default 取得 `low`（全部告警），升級後推送行為不變 | `rollbackNotificationChannelMinSeverity`：卸 CHECK 與欄位。**有損但方向安全**：門檻設定沒有第二處存放，回退後一律回到全部推送 |
| `20260930_identity_group_mappings` | 新增 `external_groups`、`group_user_group_mappings` 及兩種逐規則支持表，角色規則加字典外鍵，有效群組成員加 `manual`；舊角色事實依同來源同角色的啟用規則建立支持，無規則事實撤除並記遷移稽核，舊成員標為手動；不推進憑證世代 | `rollbackIdentityGroupMappings`：拒絕執行；回退以升級前備份還原 |
| `20261012_daily_review_signoff` | 每日簽核改版：`daily_review_logs` 加 11 欄（`signed_at`、`timezone`、`timezone_inferred`、`window_start`、`window_end`、`due_at`、`late`、`delay_reason`、`coverage`、`source_status`、`enabled_basis`；見第 21 節），建 `security_policy_history` 與 `idx_security_policy_history_key_at`（`(policy_key, changed_at)`；見第 21a 節），共 **21 條 DDL**（11 加欄、1 建表、1 索引、8 條回填後的 `SET NOT NULL`）。**回填既有簽核列**：`signed_at=created_at`；`timezone` 為升級當下偵測的伺服器時區並標 `timezone_inferred=true`；起訖、準時期限依該時區計算，`late=false`；`coverage=until_signed`（舊快照只涵蓋到簽核時刻）；`source_status=complete`；`enabled_basis=recorded`；`review_date` 與 `snapshot_json` 不動。**重建啟用歷史**：由操作日誌中的政策變更紀錄重播 `daily_review_enabled`，無法證明開關狀態的區段（審計已清除、前後銜接不上、與現值不一致）一律推定為開並以 `migration_presumed_*` 來源標明，推定區段以 baseline 建立時刻為起點；有簽核紀錄的日子一律在範圍內（`migration_sign_record`）。時區歷史寫一筆初值（`migration_upgrade`），政策列尚無 `daily_review_timezone` 時寫入同一偵測值。回填量與 `daily_review_logs` 列數及政策變更審計列數成正比。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS` | `rollbackDailyReviewSignoff`：刪 11 欄與 `security_policy_history`。**Down 有損、開發庫限定**：失去延遲原因、切日時區、遲簽標示與全部變更歷史。**生產沒有回滾入口**：回退＝部署回舊版映像並還原升級前備份（見 `docs/ops/upgrade-sop.md` §4） |
| `20261016_authz_permission_model` | 權限模型：`roles` 加 `builtin_key varchar(32)` 與部分唯一索引 `uq_roles_builtin_key`、CHECK `roles_builtin_key_check`（值域四個內建範本識別）；`user_roles` 加 `scope_kind varchar(8) NOT NULL DEFAULT 'global'` 與 CHECK `user_roles_scope_kind_check`；新表 `user_group_roles`、`role_binding_nodes`、`authz_state`（見第 63 至 65 節）。同一交易內於 DDL 之後執行資料步驟：前置檢查四個內建角色名各「恰一列未刪除」或「完全缺列」（只剩軟刪除列或多列未刪除即整筆不套用，連 DDL 都不執行）、缺列者依種子補建、只對 `builtin_key IS NULL` 的四個內建名稱列標記、套用前後各算一次遷移報告且須逐字相同（不同則整筆回滾）、寫入 `authz_state` 初始列與報告（已有報告則不動）。不改寫任何 `user_roles` 既有列 | `rollbackAuthzPermissionModel`：**一律回拒絕錯誤**。舊版看不到群組指派與內建範本識別，指回上一版不是安全操作；回退只走還原升級前備份。管理腳本因此拒絕直接指回 |
| `20261017_permission_state_attestation` | 權限附證與還原世代：新表 `permission_state_events` 與唯一索引 `uq_permission_state_events_seq`、CHECK `permission_state_events_kind_check`（見第 66 節）；`audit_checkpoints` 加 `perm_state_snapshot`、`perm_format`、`perm_event_seq`、`perm_event_head`、`perm_reconciled`、`perm_signature` 六個可空欄（第 37 節；`perm_signature` 其後由 `20261018_checkpoint_v4_attestation` 卸下）；`authz_state` 加 `restore_generation`、`restore_op_id`、`restore_input_digest`、`restore_status`（皆 NOT NULL DEFAULT `''`）與可空的 `restored_at`（第 65 節）；`refresh_tokens`、`agent_tokens`、`asset_authorizations` 各加 `restore_generation varchar(64) NOT NULL DEFAULT ''`。共 **16 條無條件 DDL**，無資料步驟、無回填：存量檢查點的附證欄為 NULL（尚未涵蓋），存量世代為空字串（升級不讓任何人登出） | `rollbackPermissionStateAttestation`：**一律回拒絕錯誤**。與 `20261016_authz_permission_model` 同一個模型邊界，回退只走還原升級前備份 |
| `20261017_permission_state_event_integrity` | 權限狀態事件的逐列完整性驗證碼：`permission_state_events` 加 `integrity_hmac character varying(64) DEFAULT '' NOT NULL` 與 `key_version bigint DEFAULT 0 NOT NULL`（第 66 節）。共 **2 條無條件 DDL**，無資料步驟、無回填：執行時拿不到完整性密鑰，既有列保持空字串，對帳時視為不可信、計為無來源變動並告警，由超級管理員確認後成為新基準 | `rollbackPermissionEventIntegrity`：**一律回拒絕錯誤**。與 `20261016_authz_permission_model` 同一個模型邊界，回退只走還原升級前備份 |
| `20261017_role_definitions` | 角色定義：`roles` 加 `definition_version bigint NOT NULL DEFAULT 0`、`template_role_id bigint`；`roles_builtin_key_check` 重建為含 `identity_admin`／`security_admin` 的值域；新表 `role_permissions`（`role_id`＋`permission_key` 複合主鍵、外鍵指向 `roles`；見第 67 節）。前置檢查：預定的兩個範本名稱已被任何角色（含軟刪列）使用即整筆不套用且不留部分結構。資料步驟：補建兩個鎖定範本（不指派任何人）；DDL 前後各算一次存量角色與全部指派的摘要報告，須逐字相同，否則整筆回滾。存量列的 `definition_version` 皆為 `0`，不改任何 `user_roles`／`user_group_roles` 列 | `rollbackRoleDefinitions`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261018_system_security_alerts` | 系統安全告警：重建 `command_alerts_kind_check` 使值域含 `system_security`，重建 `command_alerts_session_ref` 使 `session_id` 為空也允許此種告警（`rule_id` 必為空由既有的 kind↔rule_id CHECK 承擔）；新表 `system_alert_details`（主鍵即 `command_alerts.id`，外鍵級聯刪除；類型與未轉發兩條索引；見第 68 節）、`system_alert_outbox`（逐目的地投遞佇列，目的地網址與簽章密鑰信封加密；狀態、目的地類型、語言三條 CHECK，告警與到期兩條索引；見第 69 節）、`system_alert_severity_overrides`（逐類型分級覆寫，分級 CHECK；見第 70 節）。共 **11 條 DDL**（4 條重建約束、3 建表、4 索引），只加結構、不回填，升級本身不產生告警或投遞列 | `rollbackSystemSecurityAlerts`：**一律回拒絕錯誤**。告警與投遞紀錄屬證據，回退只走還原升級前備份 |
| `20261019_asset_host_key_address` | 主機指紋記錄的撥號位址：`asset_host_keys` 加 `host character varying(255) DEFAULT '' NOT NULL`、`port bigint DEFAULT 0 NOT NULL`、`reset_pending boolean DEFAULT false NOT NULL` 與索引 `idx_asset_host_keys_address`＝`(host, port)`（見第 13 節），共 **4 條 DDL**。DDL 之後同一交易內**回填**：以 `LEFT JOIN assets`（不濾軟刪）逐列依 `model.Asset.HostKeyAddress` 推出撥號位址，只寫 `host` 仍為空的列的 `host`、`port`；擁有者資產已不存在或協定沒有 SSH 撥號者留空，下次自身列相符時補上。不動 `asset_id`、指紋與公鑰；可重入 | `rollbackHostKeyAddress` 反序卸索引與三欄，**只供 parity 守衛與開發環境**；生產沒有回滾入口，回退只走還原升級前備份 |
| `20261020_mapping_observation_times` | 逐（帳號，通道）最近已知群組觀測時間：新表 `user_channel_observations`（複合主鍵 `(user_id, channel)`，外鍵 `fk_user_channel_observations_user` 指向 `users`；見第 71 節），共 **2 條 DDL**。DDL 之後同一交易內以 `INSERT … SELECT … ON CONFLICT (user_id, channel) DO NOTHING` **回填**：凡在 `user_role_mapping_rule_supports` 或 `user_group_mapping_rule_supports` 持有支持的（帳號，通道）得一列，`last_known_at` 取 `users.group_snapshot_channel`／`group_snapshot_at` 快照時間（僅快照通道有）與 migration 執行時刻較晚者，使重新驗證時限從升級起算；快照通道無支持時仍得一列快照時間，既無支持也無快照者不建列；不改任何規則、支持或角色列，重跑不覆寫較新的觀測 | `rollbackMappingObservationTimes`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261018_checkpoint_v4_attestation` | 檢查點第四版載荷：`audit_checkpoints` 加 `perm_origin boolean`（可空）、卸下 `perm_signature`，並建部分索引 `idx_audit_checkpoints_perm_trace`（`(seq)`，述詞為六個 `perm_*` 欄任一非 NULL；對帳端判定「是否有附證痕跡」的 EXISTS 查詢用同一述詞）；`audit_checkpoint_trims` 加 `format bigint NOT NULL DEFAULT 1`、`perm_history varchar(16)`、`unverified_count bigint`（第 37、39 節）。共 **6 條無條件 DDL**，無資料步驟、無回填：存量檢查點的 `perm_origin` 為 NULL（第四版之前的點不走第四版載荷），存量修剪錨為 `format=1`、原載荷照驗 | `rollbackCheckpointV4Attestation`：**一律回拒絕錯誤**；卸下的欄無法重建，回退只走還原升級前備份 |
| `20261022_credential_job_authorization` | 憑證背景工作授權：新表 `credential_job_authorizations`；`change_secret_plans` 加 `authorization_id`、`authorization_state`、`revision`；`change_secret_batches`、`credential_rotations` 加 `authorization_id`；`change_secret_candidates` 加 `authorization_id`、`target_fingerprint`；`credential_rotation_members` 加 `dispatch_claimed_at`、`dispatch_authz_version`、`target_fingerprint`、`requeued_by`、`requeued_by_name`、`requeued_authz_version`、`requeued_at`。資料步驟只處理已啟用且有排程的計畫：由審計列回填最後修改者或建立者，查不到才標 `needs_reauthorization` 暫停（排程與啟用設定保留）；可重入，不動任何秘密 | `rollbackCredentialJobAuthorization`：**一律回拒絕錯誤**（授權脈絡屬證據）；回退只走還原升級前備份 |
| `20261023_credential_recovery_alert` | 失權後有限驗證的告警去重：`change_secret_candidates`、`credential_rotation_members` 各加 `recovery_alerted_at timestamp with time zone`（可空）。只加欄、不回填 | `rollbackCredentialRecoveryAlert`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261024_system_alert_delivery_key` | 系統安全告警投遞識別：`system_alert_outbox` 加 `delivery_key character varying(32) DEFAULT '' NOT NULL`，對既有列以 `md5(random()::text \|\| id::text)` 各回填一次，再建唯一索引 `idx_system_alert_outbox_delivery_key`（見第 69 節）。共 **2 條 DDL** 加 1 條回填；升級時佇列通常為空 | `rollbackSystemAlertDeliveryKey`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261025_host_key_mismatch` | 主機金鑰不符觀察紀錄：新表 `asset_host_key_mismatches`（見第 13a 節）與唯一索引 `idx_asset_host_key_mismatches_asset_fp`＝`(asset_id, observed_fingerprint)`，共 **2 條 DDL**，不回填、不動 `asset_host_keys` | `rollbackHostKeyMismatch`：拒絕執行（觀察紀錄是安全事件證據）；回退以升級前備份還原 |
| `20261026_security_policy_floor_raises` | 保留下限抬升紀錄：新表 `security_policy_floor_raises`（見第 72 節），共 **1 條 DDL**，不回填、不改既有表；抬升本身不在 migration 內做，由每次啟動的冪等對帳執行 | `rollbackSecurityPolicyFloorRaises`：**一律回拒絕錯誤**（抬升紀錄是升級告知的依據）；回退以升級前備份還原 |
| `20261027_credential_host_identity` | 憑證主機身分：`asset_host_keys` 加 `trust_generation bigint NOT NULL DEFAULT 1`；`change_secret_candidates`、`credential_rotation_members` 各加八個綁定欄（`host_key_binding` 預設 `legacy`、`host_key_transport`、`host_key_record_id`、`host_key_algorithm`、`host_key_fingerprint`、`host_key_generation`、`host_key_bound_at`、`host_identity_alerted_key`）；`credential_rotation_members` 另加 `secret_sent_at`；建新表 `credential_host_identity_confirmations`（第 73 節）與其兩條索引，共 **21 條 DDL**。**資料步驟只有一個**：對 `host_key_binding = 'legacy'` 且 `secret_sent_at` 為 NULL 的成員，依既有證據保守寫入派送標記（寫入 migration 執行的時刻）。整組模式：成員狀態為 `changing`／`changed_unverified`／`applied`，或該帳號有候選列，或改密紀錄有同帳號、同目標版本且狀態為 `unverified`／`success` 的列；拆分模式：不看候選列，只看成員狀態為上述三者，或改密紀錄有同帳號、同憑證、執行時刻不早於該輪開始時刻且狀態為 `unverified`／`success` 的列。這是派送歷史的證據，不是身分回填：綁定快照欄全部維持零值，世代不回填。資料步驟可重入，只處理標記為空的 legacy 成員，不覆寫已寫入的值，不讀寫任何秘密欄位。不建資料庫觸發器 | `rollbackCredentialHostIdentity`：**一律回拒絕錯誤**（人工承接紀錄是證據）；回退只走還原升級前備份 |
| `20261028_user_release_guidance` | 使用者版本說明關閉狀態：新表 `user_release_guidance`（見第 73 節），共 **1 條 DDL**（建表語句內含複合主鍵與指向 `users` 的外鍵），不回填、不改既有表 | `rollbackUserReleaseGuidance`：**一律回拒絕錯誤**；表內只有個人偏好，丟失的代價是說明卡再出現一次，回退以升級前備份還原 |
| `20261029_credential_ownership` | 憑證管理歸屬：`credentials` 加 `owner_kind character varying(16)`、`owner_node_id bigint`（皆可空）與複合索引 `idx_credentials_owner`；新表 `credential_impact_confirmations`（第 75 節）與唯一索引 `idx_credential_impact_confirmations_actor`，共 **5 條 DDL**。**資料步驟**：只對 `owner_kind` 為 NULL 的列回填，共用憑證設為 `global`、專用憑證設為 `asset`（含已軟刪的列，同一規則）；預先設定過的列保留不動，故可重入。回填前先算報告，回填後以同一函式重算，待設定應為 0、其餘欄與預估一致，不一致即回傳錯誤使整筆交易回滾。報告（`shared_to_global`、`dedicated_to_asset`、`already_set`、`dedicated_not_single_binding`，只含筆數）以固定前綴 `credential_ownership_migration_report` 寫入後端日誌，供備份試跑與正式升級逐欄比對。不符「專用憑證恰一個未刪除掛載」的列只計入報告、不阻擋升級 | `rollbackCredentialOwnership`：**一律回拒絕錯誤**，不提供回滾；回退只走還原升級前備份 |
| `20261031_change_secret_scope_columns` | 改密範圍欄位：`change_secret_batches` 加 `shared_credential_owner_kind character varying(16) NOT NULL DEFAULT 'global'` 與 `shared_credential_owner_node_id bigint`；`credential_job_authorizations` 加 `target_mount_bound text NOT NULL DEFAULT ''`，共 **3 條 DDL**。只加欄、不回填，既有列取預設值（批次歸屬為 `global`、掛載上界為空），可隨升級前備份還原 | `rollbackChangeSecretScopeColumns`：**一律回拒絕錯誤**，不提供回滾；回退只走還原升級前備份 |
| `20261101_scoped_template_builtin_keys` | 範圍化管理範本的內建識別值域：`roles_builtin_key_check` 重建為含 `asset_admin`／`authz_admin` 的值域（共八個識別）。只有 DDL，不寫角色列、不改任何 `user_roles`／`user_group_roles` 列；兩個範本列由啟動資料步驟種入（見 Role 欄位表之後的「範圍化管理範本的種入」） | `rollbackScopedTemplateBuiltinKeys`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261102_db_account_rotation` | 改密紀錄的傳輸風險欄：`change_secret_records` 加 `transport_risk character varying(32) NOT NULL DEFAULT ''`，共 **1 條 DDL**。只加欄、無資料步驟，既有紀錄為空字串（未標示），不回填 | `rollbackDBAccountRotation`：**一律回拒絕錯誤**，不提供回滾；回退只走還原升級前備份 |
| `20261102_host_account_inventory` | 主機帳號盤點：建 `host_account_scans`（第 76 節，含 `platform`／`identity_mode`／`status` 三條 CHECK、索引 `idx_host_account_scans_asset` 與部分唯一索引 `uniq_host_account_scans_active`）與 `host_account_findings`（第 77 節，含 `status` CHECK、唯一索引 `idx_host_account_findings_asset_user` 與部分索引 `idx_host_account_findings_open_privileged`），共 **6 條 DDL**。純新表、無回填、不改既有表 | `rollbackHostAccountInventory`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261102_asset_account_purpose` | 資產帳號用途：`asset_accounts` 加 `purpose character varying(16) NOT NULL DEFAULT 'login'`（值域 `login`／`executor`，既有列經預設值為 `login`）與部分唯一索引 `idx_asset_accounts_executor`＝`(asset_id) WHERE purpose = 'executor' AND deleted_at IS NULL`（每資產至多一筆未刪除的堡壘機專用帳號），共 **2 條 DDL**；純加法、無資料步驟。`credential_secret_versions.created_reason` 值域加 `generated` 屬應用層值域，不改 DDL | `rollbackAssetAccountPurpose`（卸索引與欄；非正式環境回退手段） |
| `20261103_asset_account_executor_source` | 執行身分來源：`asset_accounts` 加 `executor_source character varying(16) NOT NULL DEFAULT ''`（值域 `generate`／`inline`／`shared`／`convert`，既有列經預設值為空字串），共 **1 條 DDL**；純加法、無資料步驟、不回填 | `rollbackAssetAccountExecutorSource`（卸欄；非正式環境回退手段） |
| `20261103_change_secret_execution_method` | 改密紀錄的執行方式：`change_secret_records` 加 `execution_method character varying(32) NOT NULL DEFAULT 'self'`、`executor_account_id bigint NOT NULL DEFAULT 0`、`executor_username character varying(100) NOT NULL DEFAULT ''`、`executor_credential_id bigint NOT NULL DEFAULT 0` 四欄，記代改當下堡壘機專用帳號的快照，共 **4 條 DDL**；純加法、無資料步驟、不回填，既有紀錄經預設值為 `self`（帳號自行改密） | `rollbackChangeSecretExecutionMethod`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261103_executor_login_checks` | 堡壘機專用帳號測試登入結果：建 `executor_login_checks`（第 78 節），共 **2 條 DDL**（1 建表＋1 一般索引 `idx_executor_login_checks_asset`）；只建表與索引，不回填、不改既有表、不設外鍵、無 CHECK | `rollbackExecutorLoginChecks`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261105_keystroke_records` | 鍵盤紀錄中繼資料：建 `keystroke_records`（第 79 節），共 **4 條 DDL**（1 建表＋2 唯一索引 `idx_keystroke_records_record_uuid`／`idx_keystroke_records_session_id`＋1 一般索引 `idx_keystroke_records_status`）；只建表與索引，不回填、不改既有表、不設外鍵、無 CHECK | `rollbackKeystrokeRecords`：**一律回拒絕錯誤**；回退只走還原升級前備份，舊版忽略新表與新目錄 |
| `20261113_api_tokens` | 個人 API 憑證：建 `api_tokens`（第 80 節，主鍵、`fk_api_tokens_user`／`fk_api_tokens_revoker` 兩條外鍵、唯一索引 `idx_api_tokens_token_hash`、一般索引 `idx_api_tokens_user_revoked`）與 `api_token_roles`（第 81 節，複合主鍵、`fk_api_token_roles_token`（ON DELETE CASCADE）／`fk_api_token_roles_role` 兩條外鍵）；`audit_logs` 加 `api_token_id bigint`、`api_token_name character varying(100)` 兩個可為 NULL 的欄位與索引 `idx_audit_api_token_created`＝`(api_token_id, created_at)`，共 **7 條 DDL**（2 建表＋2 索引＋2 加欄＋1 稽核索引）。純新增、無資料步驟、既有列不變（新欄為 NULL）；無 CHECK。稽核索引建在既有的 `audit_logs` 上，依 PostgreSQL 的一般行為需掃描該表的既有列，耗時可能隨其列數增加 | `rollbackAPITokens`：**一律回拒絕錯誤**；回退只走還原升級前備份，舊版忽略新表與新欄 |
| `20261115_user_group_name_live_unique` | 使用者群組名稱的唯一性只計未刪除列：`DROP INDEX idx_user_groups_name` 後建 `CREATE UNIQUE INDEX idx_user_groups_name ON user_groups (name) WHERE (deleted_at IS NULL)`，共 **2 條 DDL**。無資料步驟、既有列不變；新索引比舊索引寬鬆，既有資料必然成立 | `rollbackUserGroupNameLiveUnique`：先檢查 `user_groups` 是否有同名的多列（含已刪除）；有則在任何 DDL 之前回錯並列出重複名稱的樣本，索引與版本紀錄維持不變，回退只走還原升級前備份；沒有則重建涵蓋全部列的唯一索引 |
| `20261118_api_token_role_level` | 個人 API token 授權角色的層級：`ALTER TABLE api_token_roles ADD COLUMN level character varying(16) DEFAULT 'read_write'::character varying NOT NULL` 與 `ALTER TABLE api_tokens ADD COLUMN levels_recorded boolean DEFAULT false NOT NULL`，共 **2 條 DDL**。無資料步驟；既有列由預設值取得 `read_write`（升級前的 token 每個授權角色皆可讀寫，行為不變）與 `levels_recorded = false`（標為升級前建立）；無 CHECK，值域由程式把關（讀到 `read_write` 以外的值一律視為唯讀） | `rollbackAPITokenRoleLevel`：先刪 `api_tokens.levels_recorded`，再刪 `api_token_roles.level`。有損（層級遺失，所有授權角色回到可讀寫），只供 parity 守衛與開發環境；生產回退只走還原升級前備份，回退前須先撤銷含唯讀角色的 token（彙總為唯讀或混合者） |
| `20261120_notification_delivery_layer` | 通知投遞層：建 `notification_messages`（第 82 節，五條 CHECK、指向 `command_alerts` 的級聯外鍵，三條索引）；`system_alert_outbox` 加 `category`、`message_id`（級聯外鍵指向新表）、`severity`、`dest_target`、`end_reason`、`throttled_since`、`dest_version`，`alert_id` 去掉 NOT NULL，重建 `state`（加 `canceled`）、`dest_type`（加 `slack_app` 與空字串）、`dest_language`（加空字串）三條 CHECK，新增 `category`、`severity`、`end_reason`、`snapshot_ref`、`live_ref` 五條 CHECK，新增 `(source_channel_id, created_at)` 與 `message_id` 兩條索引，到期部分索引改為 `(source_channel_id, dest_version, next_attempt_at)`（第 69 節）；`notification_channels` 型別 CHECK 加 `slack_app`，加 `target`、`destination_changed_at`、`destination_version`、`abandon_notified_at`（第 11 節）。共 **34 條 DDL** 加 1 條回填（加 `severity` 欄之後、加約束之前，以 `UPDATE … FROM command_alerts` 取所屬告警的分級）；既有列的類別由預設值取得 `system_security_alert`，快照、投遞識別與嘗試次數不變 | `rollbackNotificationDeliveryLayer`：**一律回拒絕錯誤**。新欄位與新狀態值在舊結構無處存放，投遞紀錄屬證據；回退只走還原升級前備份 |
| `20261121_notification_delivery_last_failed` | `system_alert_outbox` 加 `last_failed_at timestamp with time zone`（可空；最近一次登記失敗的時刻），共 **1 條 DDL**，無資料步驟，升級前的列為空 | `rollbackNotificationDeliveryLastFailed`：刪欄。有損（失去失敗時刻），只供 parity 守衛與開發環境 |
| `20261121_notification_delivery_ended_at` | `system_alert_outbox` 加 `ended_at timestamp with time zone`（可空；轉為放棄或已取消的時刻，供近 24 小時與近 7 天的放棄筆數），共 **1 條 DDL**，無資料步驟，升級前已是終態的列為空、不計入上述統計 | `rollbackNotificationDeliveryEndedAt`：刪欄。有損，只供 parity 守衛與開發環境 |
| `20261121_targeted_notification` | 定向通知：`notification_channels` 加 `direct_message_enabled boolean DEFAULT false NOT NULL` 與可空的 `dm_issue_notified_at`，CHECK `notification_channels_direct_message_type_check`（`NOT direct_message_enabled OR type = 'slack_app'`），部分唯一索引 `idx_notification_channels_direct_message`（`((1)) WHERE direct_message_enabled`，至多一個通道開啟）；`system_alert_outbox` 加 `audience character varying(16) DEFAULT 'channel' NOT NULL` 與可空的 `recipient_user_id`（不設外鍵），CHECK `system_alert_outbox_audience_check`（`channel`／`user`）與 `system_alert_outbox_recipient_ref`，重建 `end_reason` CHECK 加六個值，部分唯一索引 `idx_system_alert_outbox_message_recipient`（`(message_id, recipient_user_id) WHERE audience = 'user'`），到期部分索引改為 `(source_channel_id, dest_version, audience, next_attempt_at)`（第 11、69 節）。共 **13 條 DDL**，無資料步驟；既有通道為 false、既有紀錄 `audience = 'channel'` 且收件人為空 | `rollbackTargetedNotification`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261201_webauthn` | passkey：建 `webauthn_credentials`（第 83 節，主鍵、`fk_webauthn_credentials_user`（ON DELETE CASCADE）、唯一索引 `idx_webauthn_credentials_credential_id`、一般索引 `idx_webauthn_credentials_user_id`）與 `webauthn_challenges`（第 84 節，主鍵、CHECK `webauthn_challenges_purpose_check`、`fk_webauthn_challenges_user`（ON DELETE CASCADE）、`fk_webauthn_challenges_target`（指向 `webauthn_credentials`，ON DELETE CASCADE）、唯一索引 `idx_webauthn_challenges_challenge_hash` 與 `idx_webauthn_challenges_flow`、一般索引 `idx_webauthn_challenges_expires_at`），共 **7 條 DDL**（2 建表＋5 索引）。純新增、不動 `users`、無資料步驟：沒有 passkey 的帳號，是否需要登入第二步的判定與升級前相同 | `rollbackWebAuthn`：**一律回拒絕錯誤**；回退只走還原升級前備份。舊版不認得 passkey，直接降版會讓只綁 passkey 的帳號失去第二因子，發行清單不宣告可直接降回前一版 |
| `20261201_passkey_admin_alert_mark` | `users` 加 `passkey_admin_alerted_at timestamp with time zone`（可空；「只有 passkey 的管理者」系統告警的去重標記），共 **1 條 DDL**，無資料步驟，升級前的列為空：升級後第一次檢查對處於該狀態的帳號各發一則 | `rollbackPasskeyAdminAlertMark`：刪欄。有損（失去「已發過」的標記，之後的檢查會對仍處於該狀態的帳號再發一則），只供 parity 守衛與開發環境 |
| `20261221_system_alert_skipped_channels` | `system_alert_details` 加可空的 `skipped_channels text`，無回填 | 刪欄，會失去歷史略過清單，僅供開發環境 |
| `20261222_executor_host_jobs` | 專用帳號主機動作：建 `executor_host_provisions`（第 85 節）、`executor_host_jobs`（第 86 節）、`executor_host_job_items`（第 87 節），共 **9 條 DDL**（3 建表＋4 索引＋重建 `credential_job_authorizations_source_kind_check` 的刪除與新增各 1）；8 條新 CHECK、2 條外鍵（佈署紀錄 → `asset_accounts`、項目 → 工作，皆 `ON DELETE CASCADE`）、1 條部分唯一索引；不回填 | `rollbackExecutorHostJobs`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261224_executor_host_source_mode` | 主機動作的來源限定改為三選一：`executor_host_jobs` 加 `source_mode`、`source_unknown_mode` 與各自的 CHECK，卸 `restrict_source`；`executor_host_job_items` 加 `source_restriction`；`executor_host_provisions` 加 `source_uncertain`，共 **7 條 DDL**。資料步驟：建立與重新佈署的既有工作依原布林值換成 `apply` 或 `none`，選 `apply` 的工作其項目補上工作的清單 | `rollbackExecutorHostSourceMode`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261224_executor_host_item_account_origin` | `executor_host_job_items` 加 `source_account_origin` 與其 CHECK（`default`／`specified`），共 **3 條 DDL**（加欄、移除欄位預設值、加 CHECK）。既有列補為 `specified`，補完不留預設值，漏填會被拒 | `rollbackExecutorHostItemAccountOrigin`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261224_executor_host_item_provision_origin` | `executor_host_job_items` 加 `provision_origin` 與其 CHECK（空、`created`／`adopted`），共 **2 條 DDL**；不回填，既有列為空字串。升級時還在排隊的移除會停下，重試時重新確認 | `rollbackExecutorHostItemProvisionOrigin`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261224_executor_host_item_provision_ref` | `executor_host_job_items` 加 `provision_ref`，共 **1 條 DDL**；不回填，既有列為空字串，對排隊中移除的影響同上一條 | `rollbackExecutorHostItemProvisionRef`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261225_executor_token_access` | 以 API token 使用專用帳號能力所需的欄位：`host_account_scans` 加 token 識別與名稱、重建狀態 CHECK 加入 `cancelled`；`assets` 加三個位址來源欄；`executor_host_jobs` 加五欄；`executor_host_job_items` 加十欄與主機金鑰判定的 CHECK，共 **23 條 DDL**。不回填，既有列的新欄位為空，與 0 台或否分得開 | `rollbackExecutorTokenAccess`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261226_executor_bulk_operations` | `executor_host_jobs` 增加可空的 `run_login_check`，動作約束重建並加入 `attach`，共 **3 條 DDL**；不回填，舊工作維持 NULL | `rollbackExecutorBulkOperations`：**一律回拒絕錯誤**；回退只走還原升級前備份 |
| `20261231_executor_host_item_debug_info` | `executor_host_job_items` 加 `debug_info`，共 **1 條 DDL**；不回填，既有列為空字串 | `rollbackExecutorHostItemDebugInfo`：**一律回拒絕錯誤**；回退只走還原升級前備份 |

執行序仍由 `migrations` 陣列的順序決定；日後新增增量 migration 時照舊。

> **升級注意**：baseline 之後的七十四條增量於既有部署升級時自動套用（段 1，無 codec 依賴），
> 依 `migrations` 陣列的順序在同一次啟動內跑完。依各條 Up 對既有資料列做了什麼，分三類：
>
> - **讀寫存量資料列，耗時隨對應表的列數成長（14 條）**：`20261120_notification_delivery_layer`（以 `UPDATE … FROM command_alerts` 回填 `system_alert_outbox` 既有列的分級，另在該表加欄、加約束、建索引並建一張新表；系統安全告警的投遞隨告警記錄保存，耗時隨該表的列數成長）、
>   `20260826_source_ip_forensics`（冷啟動回填，以 `INSERT … SELECT` 彙整 `sessions` 與 `audit_logs` 的登入成功列）、
>   `20260906_credential_library`（逐筆把存活的 `asset_accounts` 列轉為專用憑證，帳號數通常遠小於會話與稽核的存量）、
>   `20260921_access_request_items`（以 `INSERT … SELECT` 為每張未軟刪的 `access_requests` 回填一項）、
>   `20260921_access_request_item_decisions`（三段 `UPDATE`，連結 `access_request_items`、`access_requests`、
>   `asset_authorizations` 與 `access_request_approvals`）、`20260930_identity_group_mappings`（既有角色規則與映射事實建立字典及逐規則支持，既有群組成員標為手動）、`20261012_daily_review_signoff`（回填既有 `daily_review_logs` 列，並逐列讀取政策變更的 `audit_logs` 列重建每日審閱的啟用歷史）、`20261019_asset_host_key_address`（逐列回填 `asset_host_keys` 的撥號位址，讀 `assets`；另在該表建 `(host, port)` 索引）、`20261020_mapping_observation_times`（以 `INSERT … SELECT` 自 `users` 的群組快照與兩張映射支持表回填 `user_channel_observations`）、`20261022_credential_job_authorization`（對每個已啟用且有排程的計畫查詢 `audit_logs` 指認發起者，寫入授權列或標記暫停；耗時隨這類計畫的數量與 `audit_logs` 的存量成長）、`20261024_system_alert_delivery_key`（對 `system_alert_outbox` 的既有列各回填一個隨機投遞識別，再建唯一索引；升級時該表通常為空）、`20261027_credential_host_identity`（對 `credential_rotation_members` 的 legacy 成員做兩段條件式 `UPDATE`，相關子查詢讀 `change_secret_candidates`、`change_secret_records`、`credential_rotations`；耗時隨成員與改密紀錄的列數成長，另有 21 條 DDL 在三張既有表加欄、建一張新表）、`20261029_credential_ownership`（對 `owner_kind` 為 NULL 的 `credentials` 列做兩段條件式 `UPDATE` 回填歸屬，回填前後各算一次報告，其中一欄以相關子查詢讀 `asset_accounts`；耗時隨憑證與帳號的列數成長，另有 5 條 DDL 在 `credentials` 加兩欄與一個複合索引、建一張新表與其唯一索引）、`20261224_executor_host_source_mode`（以兩段 `UPDATE` 轉換 `executor_host_jobs` 與 `executor_host_job_items` 的既有列；升級時這兩張表通常為空）。
> - **只寫固定少量的列，不隨存量成長（5 條）**：`20260921_alert_rule_direction`（種入 2 條輸出規則）、
>   `20260921_agent_subject_rules`（種入 2 條 agent 規則）、`20260923_agent_lateral_rule_pattern`（以唯一的規則名稱改寫至多 1 列）、`20261016_authz_permission_model`（標記至多 4 個內建角色列、補建缺列的內建角色、寫 `authz_state` 一列；遷移報告需計數 `user_roles`、`roles` 與 `users`，該段耗時隨這三表的列數成長，其餘為 DDL）、`20261017_role_definitions`（補建 2 個鎖定範本；前後摘要需讀 `roles`、`user_roles`、`user_group_roles`，該段耗時隨這三表的列數成長）。
> - **只有 DDL，Up 不含讀寫資料列的 DML 語句（55 條）**。`20261025_host_key_mismatch`（新表＋唯一索引）、`20261026_security_policy_floor_raises`（新表）與 `20261028_user_release_guidance`（新表，含指向 `users` 的外鍵）與 `20261201_webauthn`（兩張新表，含指向 `users` 的外鍵）屬此類。其中 22 條在既有表上建索引或加 CHECK／外鍵：
>   `20260825_evidence_offsite`（`sessions`）、`20260826_db_query_console`（`session_commands`）、
>   `20260903_rotation_evidence_report`（`asset_accounts`、`audit_export_jobs`）、`20260905_account_batch_rotation`（`change_secret_records`）、
>   `20260921_identity_agent_principal`（`users`、`sessions`）、`20260921_principal_integrity`（`audit_failure_events`）、
>   `20260921_agent_audit_ledger`（`sessions`、`alert_rules`）、`20260921_agent_breaker_alert` 與 `20260924_sensitive_reveal_alert`
>   （`command_alerts`）、`20260929_notification_channel_min_severity`（`notification_channels`，另加一個帶常數預設的欄）、`20261018_system_security_alerts`（重建 `command_alerts` 兩條 CHECK，另建三張新表）、`20261018_checkpoint_v4_attestation`（`audit_checkpoints` 建一條部分索引，另加欄、卸欄，`audit_checkpoint_trims` 加三欄）、`20261101_scoped_template_builtin_keys`（重建 `roles` 的內建識別 CHECK）、`20261102_asset_account_purpose`（`asset_accounts` 建一條部分唯一索引，另加一個帶常數預設的欄）、`20261113_api_tokens`（`audit_logs` 建索引，另加兩個可空的欄；另建兩張新表，含指向 `users` 與 `roles` 的外鍵）、`20261115_user_group_name_live_unique`（`user_groups` 的名稱唯一索引重建為部分索引）、`20261121_targeted_notification`（`notification_channels`、`system_alert_outbox` 加 CHECK 與部分索引，另加帶常數預設或可空的欄）、`20261222_executor_host_jobs`（`credential_job_authorizations` 重建來源種類 CHECK，另建三張新表，其一含指向 `asset_accounts` 的外鍵）、`20261224_executor_host_item_account_origin`（`executor_host_job_items` 加欄與 CHECK）、`20261224_executor_host_item_provision_origin`（同表加欄與 CHECK）、`20261225_executor_token_access`（重建 `host_account_scans` 的狀態 CHECK，`executor_host_job_items` 加 CHECK，另在這兩張表與 `assets`、`executor_host_jobs` 加可空的欄）、`20261226_executor_bulk_operations`（重建 `executor_host_jobs` 的動作 CHECK，另加可空的欄）。依 PostgreSQL 的一般行為，這類語句需掃描該表的既有列，耗時可能隨其列數增加，但不改寫資料列。
>   另外 29 條只建新表、加帶常數預設或可空的欄、放寬欄位型別，或卸欄與卸索引：
>   `20260824_audit_export_jobs`、`20260903_security_policies_value_text`、`20260904_windows_local_account_rotation`、
>   `20260906_credential_library_contract`、`20260908_role_state_checkpoint`、`20260908_group_role_mapping`、
>   `20260909_policy_groups`、`20260913_kek_topology`、`20260921_agent_audit_actions`、`20260921_agent_visibility_exposures`、
>   `20260922_agent_session_token_name`、`20260924_agent_tool_call_args_retained`、`20261017_permission_state_attestation`、
>   `20261017_permission_state_event_integrity`、`20261023_credential_recovery_alert`、`20261031_change_secret_scope_columns`、`20261102_db_account_rotation`、`20261102_host_account_inventory`、`20261103_asset_account_executor_source`、`20261103_change_secret_execution_method`、`20261103_executor_login_checks`、`20261105_keystroke_records`、`20261118_api_token_role_level`、`20261121_notification_delivery_last_failed`、`20261121_notification_delivery_ended_at`、`20261201_passkey_admin_alert_mark`、`20261221_system_alert_skipped_channels`、`20261224_executor_host_item_provision_ref`、`20261231_executor_host_item_debug_info`。依 PostgreSQL 的一般行為，
>   這些語句通常不需掃描或重寫既有列，耗時通常與存量無關。
>
> 升級程序見 `docs/ops/upgrade-sop.md`。
>
> **`20260906_credential_library` 之後還有一段解封後才跑的轉換**：憑證密文的欄位身分改綁與既有
> 隱性共用關係的合併需要 codec，故走 post-unseal 佇列（見下）。段 1 的兩條 migration 先讓每個
> 帳號各得一筆專用憑證，合併在段 2 才發生。
>
> 離機儲存**設定面**的 env→DB seed 需要 codec，另走 post-unseal 佇列（見下）；
> 剪貼簿 `content`→`content_enc` 轉換則走 **post-unseal 佇列**（段 2，需 codec，見下）。

**post-unseal 資料 migration**：需要 codec（信封加解密）的資料遷移不得在段 1 執行，
改登記於 post-unseal 佇列、由段 2 於 `InitKeyManager` 成功後執行。現有四項：

1. 剪貼簿 `content`→`content_enc` 的加密回填（加欄→逐筆加密→刪 `content`，以「`content` 欄是否存在」
   判冪等，整段單一交易、回填失敗即 rollback 不刪欄；見第 12 節）。
2. **憑證密文轉換**（標記 `20260906_credential_secrets_converted`）：兩步包在單一交易內——
   先把段 1 原樣搬進 `credential_secret_versions` 的密文**改綁欄位身分**（信封密文的 AAD 綁
   表｜欄，那批值的 AAD 仍是帳號表的身分，以新表的身分解不開；不改綁的話 DEK 輪替與退役金鑰的
   引用掃描會逐筆失敗），再**以解密後的明文判定既有隱性共用關係能否合併**（判定涵蓋三面：明文、秘密的有無、合併後由共用憑證單一持有的四個屬性，即帳號名、秘密型別、認證方式、協定族，任一面不一致即不合併；稽核列的 reason 分 `group_secrets_mismatch` 與 `group_metadata_mismatch`，並以 `mismatch_fields` 列出不一致項目）（同一組明文的兩份
   信封密文帶各自的隨機 nonce，密文層永遠不相等，故只能比對明文）。一致者合併為一筆自動命名的
   共用憑證，成員掛載全改指、段 1 為它們建的專用憑證一併刪除；不一致者各留專用，於憑證的備註
   前置機器碼標記並每組寫一筆稽核列。任一步失敗即整段 rollback、**不寫標記**，佇列記一筆失敗並另在交易之外寫一筆 status=failure 的稽核列（details 記失敗階段與待處理筆數，不含密文或明文），
   下次啟動重試；**不得降級**為「解不開就全部各留專用」——那會靜默丟掉全部共用關係，
   而管理者從畫面上看不出差別。冪等以標記而非欄位形狀判定：本轉換不刪任何欄，
   且不一致的群組每次都會再度符合「未合併」的形狀。
3. LDAP 的 env→DB seed（標記 `20260804_ldap_env_seeded`）。
4. 離機儲存設定的 env→DB seed（標記 `20260825_offsite_env_seeded`）。

第 2 至 4 項的標記寫入 `schema_migrations` 但**不是 migration**，故一律登記於
`runtimeMarkerVersions`——漏登會讓每個跑過該項的安裝在下次啟動被自己的 fail-close 擋住。
佇列之外另有一個同性質的標記：段 2 啟動步驟中的審核範圍管理鍵補鍵（標記
`20261030_approver_scope_management_key`，不需 codec，故不進本佇列）替持有 `approverscope:manage`
的自訂角色補上 `approverscope:manage_applicant`，同樣登記於 `runtimeMarkerVersions`。其標記語義亦為
「已完成評估」：零候選也寫入，之後不再挑候選，管理員事後撤掉的鍵不會在重啟時被補回；任一角色的補鍵
失敗即該角色整筆回滾、不寫標記並中止啟動；已補完的角色保留，下次啟動重跑時因已持有兩鍵而略過。
兩項 env seed 的標記語義為**「已完成評估」而非「已建立資料」**——實際 seed、env 未啟用、
資料表非空三種終局皆寫入標記，僅基礎設施失敗不寫（留待下次啟動重試）。
此語義使「資料列被硬刪後 env 仍為啟用」不會靜默重建一個外部認證來源。

---

## 輔助結構

### AssetChange / AssetChangeDetails

用於記錄資產變更詳情（寫入 audit_logs.details）：

```go
type AssetChange struct {
    Field string      `json:"field"` // 變更欄位
    Old   interface{} `json:"old"`   // 舊值
    New   interface{} `json:"new"`   // 新值
}

type AssetChangeDetails struct {
    Changes []AssetChange `json:"changes"`

    // 本次更新因協議改離查詢主控台支援的協議，由伺服端自動清空允許資料庫清單
    AllowedDatabasesCleared      bool `json:"allowed_databases_cleared,omitempty"`
    PreviousAllowedDatabaseCount int  `json:"previous_count,omitempty"`

    // 本次更新因協定改為與改密通道不相容，由伺服端自動清空通道與其附屬欄位
    RotationChannelCleared  bool   `json:"rotation_channel_cleared,omitempty"`
    PreviousRotationChannel string `json:"previous_rotation_channel,omitempty"`
}
```

後兩對欄位與 `Changes` 內的同名 diff **並存而不重複**：diff 記的是「值從 A 變成 B」，
這一對記的是「這不是管理者送的值，是伺服端替他清的」——兩者在稽核上是不同的問題，
靠 diff 反推清空原因會把使用者的顯式清空與伺服端的自動清空混為一談。

### StringList（JSON 陣列文字欄）

`assets.allowed_databases` 的欄位型別（`backend/internal/model/string_list.go`）：

- **DB 序列化**（`Value()`）：JSON 字串陣列文字；nil 與空清單皆落 `[]`，不落 NULL
  ——稽核直讀該欄即知清單為空，不必再問「NULL 是沒設定還是設成空」。
- **讀取**（`Scan()`）：容忍 NULL 與空字串（皆為空清單）；**非法 JSON 一律回錯**，
  不默默視為空清單——本型別承載的是限制型設定，把讀不懂的內容當成「沒有限制」
  等於把資料損毀直接翻譯成權限放寬。
- **比對**（`Contains()`）：逐字元精確比對，**不做大小寫正規化**。比對對象是目標端目錄
  回傳的名稱，而各方言的大小寫語義互不相同；在我方任一側做正規化都會製造
  只在某些方言上出現的誤判。填寫時一律以目標端目錄顯示的名稱為準。

### AccountScope（帳號範圍）

`asset_authorizations.accounts` 與 `access_requests.accounts` 的欄位型別
（`backend/internal/model/asset_authorization.go`）：

```go
type AccountScope []string
const AccountScopeAll = "@ALL" // 全部帳號（別名，`@` 前綴為保留命名空間）
```

- **DB 序列化**（`Value()`）：一律 JSON 字串陣列；**nil／空一律寫成 `["@ALL"]`**
  ——庫內不存在語義待解讀的 NULL（稽核直讀該欄即可區分「全帳號」與具名範圍）。
- **讀取**（`Scan()`）：容忍 NULL／空字串／`"null"`（→ 視為 `@ALL`，回歸安全方向）；
  **非法 JSON 一律報錯**，不默默視為 `@ALL`。
- **正規化**（`NormalizeAccountScope`）：TrimSpace、去空項、去重、排序；
  含 `@ALL` 即塌縮為 `["@ALL"]`。上限 200 項、單項 ≤100 字元。
- 判定：`IsAll()`（len==0 亦為真）、`Contains(username)`（`@ALL` 恆真）。

---

## 安全特性

1. **密碼儲存**: 使用 bcrypt 雜湊
2. **憑證加密**: 使用 AES-256-GCM 加密資產密碼、SSH 私鑰與 TOTP secret（共用同一把金鑰）
3. **軟刪除**: 核心模型（users/roles/assets/asset_groups/sessions/asset_authorizations）支援軟刪除，保留稽核軌跡；audit_logs 另有 ORM 層 `BeforeUpdate`/`BeforeDelete` 雙守衛（含 Unscoped 硬刪），唯一刪除路徑為保留政策的原生 SQL 清除（清除入稽核）；稽核附屬表（session_commands、command_alerts、clipboard_events 等）為不可變記錄，僅保留政策可清除。
   **audit_logs 的清除語義**：清除單位不是「逐列過期即刪」，而是**已封檢查點區間整段清除**——
   區間須已封章、`row_count > 0`、`max_created_at < cutoff`，且交易內再確認無未過期列；刪除與 tombstone 簽章
   （`purged_at`／`purge_signature`／`purge_signing_key_version`／`purge_policy_days`）同一交易提交。
   代價是**有界過度保留**（區間內只要有一列未過期，整段暫留，部署後首輪清除會看到少量已過期列仍在，屬預期行為）；
   反向偏差（提早刪）不會發生。實刪列數少於檢查點所簽 `row_count` 時整段回滾——照清會把一起竊取洗成「合法清除」。
   genesis 之前的列（`id < genesis id_from`）不受任何檢查點覆蓋，續走逐列路徑並以 id 上界封死，兩條路徑不重疊。
   原生 SQL 刪除入口為精確清冊（`cmd/server/audit_raw_delete_sites_guard_test.go`），新增未登記的入口即測試轉紅。
4. **稽核不可變**: 稽核日誌禁止更新（BeforeUpdate 拒絕）；存取複審簽核（access_reviews）為 append-only 證據，`BeforeUpdate`/`BeforeDelete` 一律拒絕（PCI 7.2.4）
5. **敏感欄位隱藏**: 密碼、私鑰、TOTP secret、host key 公鑰本體、webhook secret、refresh token_hash、password_histories 雜湊、failed_login_attempts、totp_last_step 等欄位 JSON 標籤為 `-`
6. **稽核表無 FK**: session_commands / command_alerts 刻意不加外鍵，寫入位於會話資料路徑上，避免外鍵檢查與級聯刪除影響會話可用性與稽核資料保留
7. **認證強化（/ PCI-DSS v4.0.1）**: refresh 憑證只存 SHA-256（明文僅發放當下回傳，rotation + reuse detection）；密碼歷史防重用（8.3.7）；帳號鎖定（密碼/TOTP 失敗共用計數，8.3.4）；TOTP 防重放（totp_last_step CAS 推進，8.5.1）；access token 固定 15 分短效，撤銷殘窗有上限
8. **雙層憑證世代**: provider 級 `oidc_providers.auth_epoch` 與使用者級 `users.credential_epoch` 各自單調遞增、**永不回退**；所有簽發出去的憑證（access／refresh／scoped／login ticket／connect grant／sessions 溯源）記錄簽發當下的兩個世代，全部驗證點**現查 DB** 並列比對（不得讀程序快取，否則多副本下停用形同虛設）。provider 停用／刪除／secret 輪替推進前者，解綁外部身分／帳號停用刪除／改為僅外部登入／改密推進後者。OIDC 一次性憑證（`oidc_flow_states`／`oidc_login_tickets`）皆為原子消費、僅存雜湊或隨機值，且帶到期索引供清理排程掃描

---

### 37. AuditCheckpoint（稽核檢查點鏈）

**表名**: `audit_checkpoints`
**檔案**: `backend/internal/model/audit_checkpoint.go`
**建表方式**: baseline（`baseline_schema_audit.go`），含 `seq` 唯一索引與 `(id_from, id_to)` 複合索引

列級 HMAC 偵測得了「列被改」、偵測不了「列被刪」。檢查點以 audit_logs 的 **id 閉區間 `[id_from, id_to]`** 為覆蓋單位，
把區間內每列的 `(id, key_version, integrity_hmac)` 依 id 升冪聚合成一個雜湊，鏈接前一檢查點並以 Ed25519 簽章，
使「少了列」成為可偵測事件。封章時另取一份當下的角色指派快照一併簽入（見四個 `role_state_*` 欄），
使「管理者與稽核者的角色被直接改資料庫掛上或拿掉」同樣落在鏈的保護範圍內。
**區間主軸是 id 不是 created_at**：封存期回灌列的 `created_at` 是過去事件時刻而 id 是新取號，
時間區間必然被後來長出的列打破。空區間（`row_count=0`、`id_from = id_to + 1`）照樣蓋章並簽名。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Seq` | uint | `not null;uniqueIndex` | `seq` | 鏈序號，自 1（genesis）起嚴格連續；UNIQUE 是並發封章下不產生分叉鏈的最後防線 |
| `IDFrom` | uint | `not null;index(1)` | `id_from` | 覆蓋區間下界（含），= 前一檢查點 `id_to + 1` |
| `IDTo` | uint | `not null;index(2)` | `id_to` | 覆蓋區間上界（含），= 封章觸發時觀測到的 `MAX(id)` |
| `RowCount` | int64 | `not null` | `row_count` | 區間內實際列數（軟刪列計入） |
| `AggHash` | string | `type:varchar(64);not null` | `agg_hash` | 區間聚合雜湊（hex SHA-256） |
| `AggScheme` | string | `type:varchar(32);not null` | `agg_scheme` | 聚合演算法版本標識；編碼演進以新值表示，舊檢查點續以原 scheme 重算 |
| `PrevCheckpointHash` | string | `type:varchar(64);not null` | `prev_checkpoint_hash` | 前一檢查點「被簽章欄位＋signature」序列化的 SHA-256；genesis 錨定 `integrity_baselines` 的 `max_log_id` 與 `baseline_at` |
| `MinCreatedAt` | *time.Time | 無 | `min_created_at` | 區間內列的時間下界（空區間 NULL）。**僅供人讀與時間查詢的近似映射，不參與完整性判定** |
| `MaxCreatedAt` | *time.Time | 無 | `max_created_at` | 同上（時間上界）；同時是 retention「整區間過期才清」的判準 |
| `SealedAt` | time.Time | `not null` | `sealed_at` | 封章時刻（本機時鐘；完整性語義不依賴時鐘單調） |
| `SigningKeyVersion` | int | `not null` | `signing_key_version` | 簽章所用的 `checkpoint_signing_keys.version`；驗證依此取鑰，版本不存在計為 `signature_invalid` |
| `Signature` | string | `type:varchar(128);not null` | `signature` | Ed25519 簽章（base64） |
| `AnchorStatus` | string | `type:varchar(16);not null` | `anchor_status` | `enqueued`／`dropped`／`disabled`。封章後才發生，**不在簽章涵蓋內**；為本地盡力記錄，證明力最終取決於 syslog 收集端留存 |
| `PurgedAt` | *time.Time | 無 | `purged_at` | 合法清除（retention）的時刻；NULL 表未清除 |
| `PurgeSignature` | *string | `type:varchar(128)` | `purge_signature` | 清除 tombstone 簽章（簽 `(seq, purged_at, row_count, policy_days)`）；列不存在且無有效 tombstone 即為竄改告警 |
| `PurgeSigningKeyVersion` | *int | 無 | `purge_signing_key_version` | tombstone 所用簽章鑰版本（無此欄則簽章鑰輪替後 tombstone 不可驗） |
| `PurgePolicyDays` | *int | 無 | `purge_policy_days` | 清除當下的 `retention_audit_log_days` 值；tombstone 驗證以**本欄**重算而非現行政策值——不存則 admin 一改保留天數，全部歷史 tombstone 會同時驗不過而發出大規模假告警。本欄自身在 tombstone 簽章涵蓋內，直改仍驗不過 |
| `RoleStateHash` | *string | `type:varchar(64)` | `role_state_hash` | 封章當下角色指派快照的雜湊（長度前綴 SHA-256）；NULL＝本檢查點封於本能力上線之前，該段不涵蓋角色指派。由增量 `20260908_role_state_checkpoint` 加欄 |
| `RoleStateSnapshot` | *string | `type:text` | `role_state_snapshot` | 快照本體（正規化編碼，只含識別、不含帳號名或任何個資），使外部驗證者能自行重算雜湊而不必信任摘要欄。在簽章涵蓋內 |
| `RoleStateCount` | *int64 | 無 | `role_state_count` | 快照筆數，為本體的投影、供呈現與快路徑使用；簽章載荷內的筆數由本體現算，本欄本身不在簽章涵蓋內 |
| `RoleStateReconciled` | *bool | 無 | `role_state_reconciled` | 封章當下對帳的結論（三態：相符／不符／無基準可比而為 NULL）。不符不阻止封章——檢查點記的是現況，把現況擋下來只會讓證據缺一段 |
| `PermStateSnapshot` | *string | `type:text` | `-` | 權限附證：封章當下的權限狀態快照（固定格式、canonical 編碼，只含具型別識別與外部比對字串的不可逆指紋，不含名稱、電子郵件或秘密）。以下六欄皆可空：附證啟用之前、以及第四版之前的檢查點為 NULL（該維度「尚未涵蓋」）；皆於封章時隨列寫入，不在 `BeforeUpdate` 白名單內。由增量 `20261017_permission_state_attestation` 加欄。**第四版（`cp-agg-v4`）起六欄由檢查點自己的簽章涵蓋**：載荷的 `perm` 鍵由這組欄位重建（快照摘要由本體現算），清空、部分清空或改動任一欄都使該點自己驗不過；列表 API 以 `perm` 物件外送摘要、界標、對帳結果與起點旗標，不外送本體 |
| `PermFormat` | *int | 無 | `-` | 快照格式版本；未知版本拒絕解碼，不退回舊格式；須等於快照本體的格式版本 |
| `PermEventSeq` | *int64 | 無 | `-` | 封章當下 `permission_state_events` 的鏈頭序號 |
| `PermEventHead` | *string | `type:varchar(64)` | `-` | 該鏈頭事件的 digest（封章時由事件現算） |
| `PermReconciled` | *bool | 無 | `-` | 封章當下權限狀態對帳的結論（相符／不符／無法判定為 NULL）；只有相符的附證或起點成為後續對帳的基準 |
| `PermOrigin` | *bool | 無 | `-` | 本點是否為可信起點：封章當下以驗過章的事實（整條現存鏈逐點驗章通過、無任何附證痕跡、修剪歷史為 none、事件表為空）證明此前從未有附證，且首次啟用事件與本點同交易提交。為 true 時事件序號必為 1。帶附證的點恆非 NULL；由增量 `20261018_checkpoint_v4_attestation` 加欄 |
| `CreatedAt` | time.Time | - | `created_at` | 落庫時間 |

**ORM 守衛**：`BeforeDelete` 全拒；`BeforeUpdate` **僅**放行 `anchor_status`／`purged_at`／`purge_signature`／
`purge_signing_key_version`／`purge_policy_days` 五欄（**四個 `role_state_*` 欄不在其中**：快照本體與對帳結果在簽章涵蓋內，另兩欄是本體的投影，同樣不留事後改寫的入口）（皆為封章之後才發生、且不在檢查點簽章涵蓋內的狀態欄）
且只認 map 形式的 `Updates`（結構體形式一律拒絕，否則全欄位更新會從 `Save` 路徑溜過白名單）。
守衛由 `internal/model/audit_checkpoint_guard_test.go` 雙向釘住（拿掉守衛要紅、放寬白名單也要紅）。

---

### 38. CheckpointSigningKey（檢查點鏈簽章鑰）

**表名**: `checkpoint_signing_keys`
**檔案**: `backend/internal/model/checkpoint_signing_key.go`
**建表方式**: baseline（`baseline_schema_platform.go`），含 `version` 唯一索引；首啟由 `CheckpointSigningService` 生成 v1

形態沿匯出簽章鑰的專表＋ColumnCodec AAD 包裹，但**自始帶 `version` 與 `active` 語義**（匯出鑰無版本欄是既有缺陷）。
不納入 DataKey purpose 的版本鏈／輪替／清理機制（那套機器為對稱包裹材料而設）；防刪保障＝無任何刪除或匯出私鑰的 API ＋ ORM 守衛。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Version` | int | `not null;uniqueIndex` | `version` | 鑰版本（自 1 起）；檢查點記錄其簽章版本，驗證依此取鑰 |
| `Active` | bool | `not null;default:false` | `active` | 現行簽章鑰標記（本階段恆僅 v1 為 true）；無 active 版本即 fail-close 拒絕啟動 |
| `PublicKey` | string | `type:varchar(64);not null` | `public_key` | base64 Ed25519 公鑰（非機密，供離線驗章與清冊指紋） |
| `PrivateKeyEnc` | string | `type:text;not null` | `-` | 經 ColumnCodec 以 `RefCheckpointSigningPrivateKey` 綁定 AAD 包裹的私鑰密文；登記於 `envelopeMigrationTargets`（漏登會使退役 DEK 誤判零引用而銷毀，全部歷史檢查點從此不可驗） |
| `CreatedAt` | time.Time | - | `created_at` | 生成時間 |

**ORM 守衛**：`BeforeUpdate`／`BeforeDelete` 全拒。刪除任一曾用於簽章的版本＝以該版本簽的歷史檢查點永久不可驗，
屬單向不可逆的證據損毀。日後新增輪替時須刻意修改守衛（放行 `active` 翻轉），而非現在先留縫。

---

### 39. AuditCheckpointTrim（檢查點鏈修剪記錄）

**表名**: `audit_checkpoint_trims`
**檔案**: `backend/internal/model/audit_checkpoint_trim.go`
**建表方式**: baseline（`baseline_schema_audit.go`；步驟 5），`last_trimmed_seq` 唯一

檢查點自身到期（`retention_checkpoint_days`）時自鏈頭（最舊 seq）起整段修剪，每次修剪寫一筆本表記錄。
**落點刻意是獨立表而非 audit_log 型別**：修剪記錄必須活得比它所記錄的檢查點久，寫成 audit_log 列則它自己
會落入某個檢查點區間並在保留期到期時被 retention 清掉——鏈頭錨定隨之消失，殘鏈自此永遠無法與被修剪段接續。
修剪動作**另外**寫一筆 audit_log 留痕（人可讀的操作記錄）：留痕會過期，錨定不會。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `FromSeq` | uint | `not null` | `from_seq` | 本次修剪的 seq 閉區間下界（＝修剪前的鏈頭） |
| `LastTrimmedSeq` | uint | `not null;uniqueIndex` | `last_trimmed_seq` | 上界；UNIQUE 使同一段不會被記錄兩次 |
| `TrimmedCount` | int64 | `not null` | `trimmed_count` | 實際刪除的檢查點列數 |
| `LastTrimmedLinkHash` | string | `type:varchar(64);not null` | `last_trimmed_link_hash` | 被修剪的最後一個檢查點的鏈接雜湊＝殘鏈新鏈頭的 `prev_checkpoint_hash`；驗證端據此區分「合法修剪」與「有人挖掉鏈頭」（後者回 `seq_gap`） |
| `GenesisIDFrom` | uint | `not null` | `genesis_id_from` | 修剪前鏈上最小的 `id_from`。修剪使 `MIN(id_from)` 上移，不保存則 pre-genesis 逐列清除路徑的 id 上界會隨每次修剪自動放寬，吃到曾被區間覆蓋的 id 段 |
| `PolicyDays` | int | `not null` | `policy_days` | 觸發本次修剪的 `retention_checkpoint_days` 值 |
| `TrimmedAt` | time.Time | `not null` | `trimmed_at` | 修剪時刻 |
| `SigningKeyVersion` | int | `not null` | `signing_key_version` | 簽章鑰版本 |
| `Signature` | string | `type:varchar(128);not null` | `signature` | Ed25519 簽章（涵蓋上列全部欄位；第二版另涵蓋下方兩欄） |
| `Format` | int | `not null;default:1` | `format` | 簽章載荷版本：1＝原載荷（存量錨，位元組不變）；2＝另帶被剪段的累計權限事實。未知值不 fallback，驗章一律不過。由增量 `20261018_checkpoint_v4_attestation` 加欄 |
| `PermHistory` | *string | `type:varchar(16)` | `perm_history` | 被剪段（含之前所有修剪）的累計權限事實，單調不回退：`none`＜`attested`（曾有附證）＜`unverified`（曾有驗不過的點，或證明不了前一錨）。新錨先承接前一錨：只承接驗過章且接得上現存鏈頭者，缺錨、壞錨、換錨、未知格式一律帶 `unverified`。`format=2` 必填 |
| `UnverifiedCount` | *int64 | 無 | `unverified_count` | 本次被剪段中驗不過的點數（只計本次，供診斷；安全判定只用 `perm_history`）。`format=2` 必填 |
| `CreatedAt` | time.Time | - | `created_at` | 落庫時間 |

**修剪的一致性**：讀前錨、讀鏈、逐點驗章、簽章、刪除、寫錨在同一交易內完成（PostgreSQL 於交易開頭對本表取 `SHARE ROW EXCLUSIVE` 表鎖，兩個並行修剪因此序列化）；讀前錨失敗本輪不剪。錨值優先以被剪最後一點重算，該點驗不過時改取殘鏈新鏈頭簽章內的 `prev_checkpoint_hash`，兩者皆驗不過本輪不剪。

**ORM 守衛**：`BeforeUpdate`／`BeforeDelete` 全拒（與 `audit_checkpoints` 同級）。
**執行期保守閘**：政策若經 SQL 直改而違反跨鍵約束（檢查點保留期短於資料保留期），
retention **跳過**鏈修剪並記告警；`TrimChain` 另有「仍覆蓋現存列的檢查點絕不修剪」的內層約束（兩者為縱深）。

---

### 40. AuditRetentionWatermark（保留期清除水位）

**表名**: `audit_retention_watermarks`
**檔案**: `backend/internal/model/audit_retention_watermark.go`
**建表方式**: baseline（`baseline_schema_audit.go`），含 `class` 唯一索引。
**無 `deleted_at` 欄**——本表永不刪除，軟刪欄只會讓「被藏起來的列」與「不存在的列」在冷啟動語義上不可區分

調查工作台的保留三態（`present`／`purged`／`not_retained`）來源。
**為何另立一張表**：現行清除留痕本身是一筆 `audit_logs` 列，下一輪 retention 會把它一併清掉——
拿它當「此區間已依保留政策清除」的來源，會在最需要它的時候（區間夠舊）消失，工作台於是把
「已合法清除」誤呈為「空白」，即自己製造竄改誤報。故水位落在一張**永不清除**的表，
每類別恆定一列，體積不隨資料量成長。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Class` | RetentionClass | `type:varchar(32);not null;uniqueIndex:idx_retention_watermark_class` | `class` | 資料類別，每類別至多一列：`audit_log`／`session_command`／`command_alert`／`recording`／`clipboard_event`（末者現況不在任何 retention 目標內，恆無列＝工作台回 `not_retained`） |
| `PurgedThroughAt` | time.Time | `not null` | `purged_through_at` | 已清除資料的時間上界，**單調前進**（只可 `GREATEST` 更新）。保留天數自 90 調為 365 時若倒退，早先已清掉的區間會被重新宣稱為 present |
| `LastPurgeAt` | time.Time | `not null` | `last_purge_at` | 最近一次清除執行時刻（UI 的「最後清除於 T」） |
| `PolicyDays` | int | - | `policy_days` | 該次清除所用的保留天數；0＝永久保留（永久時不更新水位） |
| `Partial` | bool | `not null;default:false` | `partial` | 上次執行是否因單輪上限而僅部分完成；為真時 UI 另標「清除進行中」 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**索引**（實測）: `idx_retention_watermark_class`＝UNIQUE `(class)`。

**ORM 守衛**：`BeforeDelete` **全拒**（`ErrRetentionWatermarkImmutable`）。水位一旦消失，該類別回退為冷啟動語義（`present`），
已清除區間立刻被誤呈為「完整且無紀錄」。原生 SQL 繞得過本 hook，故 retention 側另有守衛測試釘住「清除迴圈不含本表」。

**誠實邊界**（須與 UI 文案一致）：`purged_through_at` 的語義是「早於此刻者**不完整**」，不是「早於此刻者全部已刪」
（分批清除、部分完成、區間化過度保留都會殘留）；本表**無簽章**，具 DB 權限者可改，是可用性標記而非防篡改證明——
工作台不得據本表作出任何完整性宣稱（audit_logs 類另有簽章化 tombstone `audit_checkpoints.purged_at/purge_signature`）。

---

### 41. AuditChainVerifyState（鏈自動驗證的營運狀態）

**表名**: `audit_chain_verify_states`
**檔案**: `backend/internal/model/audit_chain_verify_state.go`
**建表方式**: baseline（`baseline_schema_audit.go`）

檢查點鏈兩層自動驗證（近期層＋全鏈層）的執行狀態，**單列表**（ID 恆為 `AuditChainVerifyStateID`＝1，
併發 tick 只會更新同一列而非長出第二份狀態）。成功輪次的歷史沒有證據價值，異常的歷史已由
`audit_failure_events` 永久承載且帶起訖區間，故不做每輪一列。

**為何要持久化**：排程器若靜默停擺（或從未啟動），不會有任何告警發出——沒跑就沒有異常可報，
這是所有 watchdog 的共同盲點。兩層各自的最近執行時點是唯一能讓人（與稽核）看出「它其實沒在運作」的訊號。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵，恆為 1（單列語義以主鍵釘死） |
| `RecentLastRunAt` | *time.Time | - | `recent_last_run_at` | 近期層最近執行時點；nil＝從未執行 |
| `RecentLastStatus` | string | `size:16;not null;default:''` | `recent_last_status` | `passed`／`failed`／`error`（`error`＝本輪無法完成，狀態為未知而非「無異常」） |
| `RecentLastDurationMs` | int64 | `not null;default:0` | `recent_last_duration_ms` | 近期層最近一輪耗時 |
| `RecentWindowDaysEffective` | int | `not null;default:0` | `recent_window_days_effective` | 近期層本次**實際生效**的窗口天數（政策值經稽核紀錄保留天數 clamp 後）。記生效值而非設定值：承諾驗證保留期以外的範圍是空頭支票 |
| `RecentLastSeq` | uint | `not null;default:0` | `recent_last_seq` | 上次觀測到的鏈尾檢查點序號；前進即代表期間有新存證（觀測式觸發的狀態載體） |
| `FullLastRunAt` | *time.Time | - | `full_last_run_at` | 全鏈層最近執行時點；nil＝從未執行 |
| `FullLastStatus` | string | `size:16;not null;default:''` | `full_last_status` | 同 `RecentLastStatus` 的值域 |
| `FullLastDurationMs` | int64 | `not null;default:0` | `full_last_duration_ms` | 全鏈層最近一輪耗時 |
| `StructureFailedCount` | int | `not null;default:0` | `structure_failed_count` | 最近一次結構層全鏈驗證的失敗點數（兩層共用同一支驗證） |
| `ContentVerifiedIntervals` | int | `not null;default:0` | `content_verified_intervals` | 最近一輪實際驗過的內容層區間數 |
| `ContentCursorSeq` | uint | `not null;default:0` | `content_cursor_seq` | 內容層滾動位置（下一輪自此檢查點序號起推進；推至鏈尾即回捲至修剪點之後） |
| `LastFullCycleAt` | *time.Time | - | `last_full_cycle_at` | 最近一次繞完全歷史一輪的時點 |
| `OpenFailedSeqs` | string | `type:text;not null;default:''` | `open_failed_seqs` | **未結案的失敗區間集合**（JSON 物件，序號→狀態；兩層共用同一份）。假恢復修法的核心：每輪必重驗且不受列預算限制，失效事件僅在本集合清空時才准結案 |
| `LastFingerprint` | string | `size:32;not null;default:''` | `last_fingerprint` | 由「最嚴重狀態＋結構層失敗點數＋`OpenFailedSeqs`」計算的指紋，**不得由本輪驗過的區間結果計算**（會逐輪抖動而變相每輪重發通知） |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**索引**: 僅主鍵（單列表）。

**誠實邊界（須與 UI 文案一致）**：本表**不在檢查點鏈的覆蓋範圍內**（鏈只覆蓋 `audit_logs`），
可由資料庫直寫改成「最近驗過且通過」。此風險已落在既有邊界 R0（同時掌握金鑰與資料庫者）之內，不新增風險面；
但檢查點驗證頁 SHALL 明示該區塊為**營運狀態顯示而非完整性證明**——真正的證據是 `audit_failure_events`、
離機備份留存的副本，以及外部查核方以公鑰自行驗章。
對外揭露（`GET /audit-checkpoints/verify` 的既有回應，**不新增路由**）**只帶計數不帶序號清單**，
與告警出站同一條去識別紅線。

---

### 42. AuditExportJob（非同步匯出工作單）

**表名**: `audit_export_jobs`
**檔案**: `backend/internal/model/audit_export_job.go`
**建表方式**: **增量 migration `20260824_audit_export_jobs`（非 baseline）**——純新表、無加密欄、
無資料回填，增量 DDL 在全新資料庫（baseline → 本條）與既有資料庫（僅本條）上收斂到同一形狀，
不需要剪貼簿轉換那種「baseline 終態＋post-unseal 回填」雙軌。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS`。

非同步產物的工作單追蹤表。`kind` 欄出現之後它承載兩個種類：證據包（`evidence_bundle`）與
輪替證據報告（`rotation_report`）。**事件報告維持同步匯出，不走工作單**。
本表是**純狀態表、非證據**：job 列是申請者的追蹤憑據，證據義務落在 `audit_logs`（發起與下載均留痕）
與產物檔本身；drop 本表僅失去追蹤面，不觸及任何證據（故 Down 為可逆 `DROP TABLE`）。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `RequesterID` | uint | `not null;index:idx_audit_export_jobs_requester_status,priority:1` | `-` | 申請者（下載授權與清單範圍的判準；回應層另走 DisplayMap 投影） |
| `Kind` | string | `size:32;not null;default:evidence_bundle;index:idx_audit_export_jobs_kind_status,priority:1` | `kind` | 工作單種類（閉集：`evidence_bundle`／`rotation_report`）。決定由哪個打包者產出、清單走哪一種範圍、下載走哪一種授權判準。存量列以 default 回填為 `evidence_bundle`——本欄出現之前這張表只承載證據包，回填值即其實際語義。model 本身不帶 json tag，`kind` 由回應層投影輸出。由增量 `20260903_rotation_evidence_report` 加欄 |
| `RequesterName` | string | `size:50;not null` | `-` | 申請者名稱（發起當下快照，供 manifest `exported_by` 與稽核列） |
| `FilterJSON` | string | `type:text;not null` | `-` | 完整篩選條件快照（`ExportFilter` 的 JSON 序列化；供 worker 重建篩選，不出站） |
| `FilterHash` | string | `size:64;not null` | `-` | 篩選正規化 SHA-256；`pending`／`running` 去重鍵 |
| `Status` | string | `size:16;not null;index:idx_audit_export_jobs_requester_status,priority:2;index:idx_audit_export_jobs_status;index:idx_audit_export_jobs_kind_status,priority:2` | `status` | 狀態五態：`pending`／`running`／`done`／`failed`／`expired`（**無獨立「取消」態**——失權取消落 `failed` 並以 `ErrorSummary` 標因） |
| `Attempts` | int | `not null` | `-` | 打包嘗試次數（含首次）；達上限（3）即轉 `failed` |
| `ArtifactPath` | string | `size:500;not null` | `-` | 產物檔伺服器內部路徑（不出站；過期清除後清空） |
| `ArtifactSHA256` | string | `size:64;not null` | `artifact_sha256` | 產物 SHA-256（過期後仍保留供紀錄比對） |
| `ArtifactSize` | int64 | `not null` | `artifact_size` | 產物位元組大小 |
| `ErrorSummary` | string | `size:64;not null` | `error_summary` | 失敗摘要機器碼（`export_job.pack_failed`／`export_job.requester_revoked`）；成功恆空 |
| `RequestedAt` | time.Time | `not null` | `requested_at` | 發起時刻 |
| `PackagedAt` | *time.Time | - | `packaged_at` | 實際打包完成時刻（與 `RequestedAt` 一併寫入 manifest 的雙時戳） |
| `ExpiresAt` | *time.Time | - | `expires_at` | 產物過期時刻（`done` 時＝`PackagedAt`＋保留期）；逾期由 worker 清檔並轉 `expired` |
| `OffsiteObjectID` | *uint | - | `-` | 離機保管帳冊列的指標（→ `offsite_objects.id`，邏輯外鍵，不建 FK 約束）。NULL＝本 job 的產物尚未（或不會）進入離機佇列。由增量 migration `20260825_evidence_offsite` 加欄 |
| `OffsiteStatus` | string | `size:20;not null;default:''` | `-` | 帳冊 `state` 的顯示用快取，語義與 `sessions` 的同名欄逐字相同；下載中心的離機狀態行讀本欄。回應層另以 `offsite_status` 投影（本 model 本身不帶 json tag）。同一條 migration 加欄 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**索引**（DDL 於 `backend/internal/database/migration_audit_export_jobs.go`）:
- `idx_audit_export_jobs_requester_status`＝`(requester_id, status)`——下載中心清單與每申請者進行中計數的查詢面。
- `idx_audit_export_jobs_status`＝`(status)`——worker 領件（`pending` 最舊優先）與過期清掃的查詢面。
- `idx_audit_export_jobs_kind_status`＝`(kind, status)`，由增量 `20260903_rotation_evidence_report` 建立——下載中心兩個分頁的列表與 worker 領件都先以種類分流、再看狀態。
- `uniq_audit_export_jobs_active_filter`＝**部分唯一索引** `(requester_id, filter_hash) WHERE status IN ('pending','running')`
  ——`pending`／`running` 去重的資料庫層防線（admission 交易是第一道，本索引擋住繞過服務層的寫入路徑）；
  `failed`／`done` 不在 `WHERE` 內，故不阻擋重新發起、也不使舊包被復用。

**設計說明**:
- **產物與 job 列的保留期分別計**：產物檔到期後由 worker 清除並轉 `expired`——證據包產物固定 24h，
  報告產物依排程設定的保留天數（見下）；job 列（含終態）另有紀錄保存期（30 天）後清理，兩者不同源。
- **種類決定授權判準，不是只決定內容**：`evidence_bundle` 的清單與下載綁申請者本人；
  `rotation_report` 為共用產物，具 `audit:view` 即可列出與下載，且排程產出的列 `RequesterID` 為 0、
  `RequesterName` 為 `system`，打包時跳過申請者重驗（無自然人主體可失效）。
  去重鍵亦隨種類分流：報告以種類加篩選雜湊去重（不含申請者），同一排程至多一張進行中的工作單。
  `uniq_audit_export_jobs_active_filter` 是證據包側的資料庫層防線，其 `(requester_id, filter_hash)` 對
  `RequesterID=0` 的報告列仍成立，故不必為新種類改寫該索引。
- **報告產物的保留期由排程決定**：`ExpiresAt`＝`PackagedAt` 加排程的 `retention_days`（1–3650 天），
  手動產出的報告沿既有證據包保留期。到期清理與下載失效走同一套流程。
  保留期只描述資料庫記載的到期時刻：產物本身存於後端容器的匯出暫存目錄，
  未掛載 volume 時容器重建即消失，要留到保留期須掛載該目錄或啟用離機儲存
  （見 `docs/ops/backup-and-restore.md`）。
- 欄位刻意不帶 `gorm default` tag：所有欄位由程式碼顯式賦值（避免 GORM 對零值交由 DB 填值）。
- **產物暫存目錄不落資料庫**（`EXPORT_ARTIFACT_PATH`，預設 `/var/lib/custodexa/exports`）：
  屬暫存、限時清除，非備份對象（見 `docs/ops/backup-and-restore.md`）。
- **離機兩欄不另建索引**：`20260825_evidence_offsite` 只對 `sessions` 建了兩條部分索引
  （回填與保留清理的掃描面），本表沒有等價的掃描查詢——下載中心清單以既有的
  `idx_audit_export_jobs_requester_status` 取件後直讀快取欄，離機側的查詢面則落在
  `offsite_objects` 自己的四條索引上。
- **產物到期只清本機側，不動遠端物件**（產物檔依種類的保留期、job 列 30 天，兩者不同源，見上）：產品對遠端不發刪除，
  遠端副本的到期清理歸部署方的 bucket lifecycle（見第 45 節與 `docs/ops/backup-and-restore.md`）。

---

### 43. UserSourceIP（帳號來源位址基準）

**表名**: `user_source_ips`
**檔案**: `backend/internal/model/user_source_ip.go`
**建表方式**: **增量 migration `20260826_source_ip_forensics`（非 baseline）**——建表、兩條索引、
`users.allowed_cidrs` 加欄、`command_alerts_kind_check` 值域擴充與**冷啟動回填**同屬這一條。
DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS`，在已套用的庫上重跑必須大聲失敗。

帳號 × 來源位址的「**已見**」基準。它是新來源位址告警的**判定依據，不是日誌、也不是防篡改證據**
（證據是 `command_alerts` 的告警列與 `audit_logs` 的稽核列）；故**不在任何保留政策的清除目標內**
——清掉它會讓舊位址回來時再被判為新，告警就成了噪音。表大小上界＝使用者數 × 相異位址數，
每列只更新時間、不追加，無無界增長來源。
**刻意無外鍵**（與 `command_alerts` 同取向）：軟刪使用者的列保留（帳號可能重新啟用），
硬刪使用者的殘列惰性無害。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `UserID` | uint | `primaryKey;autoIncrement:false` | `user_id` | 帳號 ID。DB 側 `bigint NOT NULL`，與 `ClientIP` 合為複合主鍵 `user_source_ips_pkey`（**本表無 `id` 代理鍵**） |
| `ClientIP` | string | `primaryKey;size:50;index:idx_user_source_ips_ip_seen,priority:1` | `client_ip` | 來源位址（正規化後的字串）。DB 側 `character varying(50) NOT NULL` |
| `FirstSeenAt` | time.Time | `not null` | `first_seen_at` | 首次見到（登入或建線皆算）。DB 側 `timestamp with time zone NOT NULL` |
| `LastSeenAt` | time.Time | `not null;index:idx_user_source_ips_ip_seen,priority:2` | `last_seen_at` | 最近見到。位址候選查詢依此降序，故與 `ClientIP` 同在覆蓋索引內。DB 側 `timestamp with time zone NOT NULL` |
| `FirstSessionAt` | *time.Time | -（nullable） | `first_session_at,omitempty` | 首次自此位址**建線**的時刻；NULL＝從未建線（只登入過）。DB 側 `timestamp with time zone`（可空、無預設） |
| `FirstSessionID` | *uint | -（nullable） | `first_session_id,omitempty` | 取得首次建線資格的會話 id；NULL＝尚無勝者。DB 側 `bigint`（可空、無預設）。**同時是並發首連線的單勝者判定鍵**：條件更新只讓第一個提交者寫入，回傳值等於自己 session id 者才發告警 |

**索引**（DDL 於 `backend/internal/database/migration_source_ip_forensics.go`）:
- `user_source_ips_pkey`＝**複合主鍵** `(user_id, client_ip)`，由建表語句的
  `CONSTRAINT user_source_ips_pkey PRIMARY KEY (user_id, client_ip)` 承載；也是回填與觀察 upsert 的
  `ON CONFLICT` 目標。
- `idx_user_source_ips_ip_seen`＝`(client_ip varchar_pattern_ops, last_seen_at)`
  ——位址候選查詢是「前綴 `LIKE` ＋ 依 `MAX(last_seen_at)` 降序」的覆蓋索引。
  首欄**必須**以 `varchar_pattern_ops` 建立：非 C collation 下 `LIKE 'p%'` 不走一般 btree。
  DDL 逐字：`CREATE INDEX idx_user_source_ips_ip_seen ON user_source_ips USING btree (client_ip varchar_pattern_ops, last_seen_at)`。

**設計說明**:
- **登入不佔建線**：`FirstSeenAt` 與 `FirstSessionAt`／`FirstSessionID` 分開追蹤——登入只把位址納入基準，
  首次建線才設後兩欄並取得告警資格。「先登入再建線」的典型流程因此仍會在建線時響一次，
  登入不得抹掉「新」這件事。
- **冷啟動回填**（migration Up 的最後兩句，不在 `schemaDDLStatements()` 內——回填不是 schema）：
  自 `sessions` 全史（每組 `(user_id, client_ip)` 取最早會話為首次建線，`first_session_id` 一併填）
  與 `audit_logs` 的登入成功列（只補 `first_seen_at`／`last_seen_at`）合併，
  使部署當下**已見的位址不觸發告警**。軟刪列不計、空位址或 NULL 位址跳過；
  全新庫兩表皆空、回填零列。
- **Down 銷毀資料**：`DROP TABLE user_source_ips` 丟掉整份基準，再次 Up 後全部位址重新判為新。
  詳見「Migration 版本一覽」與 `docs/ops/upgrade-sop.md` §4。

---

### 44. OffsiteProfile（離機儲存設定世代）

**表名**: `offsite_profiles`
**檔案**: `backend/internal/model/offsite_profile.go`
**建表方式**: **增量 migration `20260825_evidence_offsite`（非 baseline）**，與 `offsite_objects` 同一條。
單列不變式沿 `ldap_directories` 的既有形態，由**三者並用**承載：
inline `CONSTRAINT offsite_profiles_singleton_check CHECK ((singleton = 1))` 鎖死值域，
＋ `idx_offsite_profiles_current`＝`UNIQUE (singleton) WHERE retired_at IS NULL`（partial）。
**CHECK 不可省**：單靠唯一索引只禁止相同值重複，`singleton=2` 仍可與 `singleton=1` 並存而使「至多一列」失效。
另有 inline `CONSTRAINT offsite_profiles_credential_mode_check`，把 `credential_mode='stored'` 與
「密文非空」釘成等價（見下）。兩條 CHECK 與該索引皆為具名斷言，登記於
`baseline_parity_pg_test.go` 的 `baselineCheckConstraints` 與 `baselineStructuralAssertions`（`pg_get_indexdef` 逐字比對）。

**建表 DDL（逐字，`backend/internal/database/migration_evidence_offsite.go`）**:

```sql
CREATE TABLE offsite_profiles (
	generation_id bigserial,
	profile_fingerprint character varying(16) NOT NULL,
	singleton integer DEFAULT 1 NOT NULL,
	provider character varying(8) NOT NULL,
	endpoint text DEFAULT ''::text NOT NULL,
	bucket character varying(255) NOT NULL,
	prefix character varying(255) DEFAULT ''::character varying NOT NULL,
	region character varying(64) DEFAULT ''::character varying NOT NULL,
	path_style boolean DEFAULT false NOT NULL,
	credential_mode character varying(16) NOT NULL,
	credentials_enc text DEFAULT ''::text NOT NULL,
	credential_revision bigint DEFAULT 0 NOT NULL,
	created_at timestamp with time zone,
	activated_at timestamp with time zone,
	retired_at timestamp with time zone,
	credentials_cleared_at timestamp with time zone,
	CONSTRAINT offsite_profiles_singleton_check CHECK ((singleton = 1)),
	CONSTRAINT offsite_profiles_credential_mode_check CHECK ((((credential_mode)::text = 'stored'::text) = (credentials_enc <> ''::text))),
	CONSTRAINT offsite_profiles_pkey PRIMARY KEY (generation_id)
)
```

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `GenerationID` | uint | `column:generation_id;primarykey` | `generation_id` | **世代識別，不可重用**（`bigserial`，序列不回頭）。帳冊的 `storage_generation_id` 以它為邏輯外鍵 |
| `ProfileFingerprint` | string | `size:16;not null` | `profile_fingerprint` | 儲存設定指紋（16 位十六進位；成分＝provider＋完整正規化 endpoint＋bucket＋prefix＋region）。**可重複**——它是連線參數的函數，「A→B→切回 A」會算出與第一世代相同的值。只作世代切換的觸發判準與顯示 |
| `Singleton` | int32 | `not null;default:1` | `-` | 現行世代唯一性的常數載體；恆為 1，由 CHECK 與 partial unique index 保證。不對外暴露——schema 層的不變式載體，非業務欄位。型別取 `int32` 使 GORM 於 PostgreSQL 映射為 `integer`，與 DDL 逐欄一致 |
| `Provider` | string | `size:8;not null` | `provider` | driver 選擇；值域同 `internal/offsite` 的 `ProviderS3`／`ProviderGCS` |
| `Endpoint` | string | `type:text;not null;default:''` | `-` | 連線端點，**完整正規化含 path**。userinfo／query／fragment 於寫入時即被拒（端點淨化），故本欄不含機密；**顯示面只印 origin**，path 不回顯、不入日誌 |
| `Bucket` | string | `size:255;not null` | `bucket` | 儲存桶名 |
| `Prefix` | string | `size:255;not null;default:''` | `prefix` | 物件 key 前綴 |
| `Region` | string | `size:64;not null;default:''` | `region` | 區域 |
| `PathStyle` | bool | `not null;default:false` | `path_style` | S3 path-style 定址 |
| `CredentialMode` | string | `size:16;not null` | `credential_mode` | 三值：`stored`（用本世代自己的憑證，密文非空）／`default_chain`（部署方**刻意**選 SDK 預設憑證鏈，密文必空）／`revoked`（曾有憑證、已由管理員撤銷，密文必空且 `credentials_cleared_at` 非空）。三值分立是為了消除「空密文」的歧義——若空密文同時代表「用預設鏈」與「已撤銷」，撤銷後仍可能靜默改走預設鏈繼續取回。`revoked` 一律不回退預設鏈 |
| `CredentialsEnc` | string | `type:text;not null;default:''` | `-` | 該世代的憑證（信封加密；明文為依 provider 的 JSON）。**write-only**：任何讀取投影、API 回應與稽核皆不含本欄與其遮罩值 |
| `CredentialRevision` | int64 | `not null;default:0` | `-` | 每次憑證變更或撤銷 +1；per-generation client 快取的失效依據。跨程序與重啟的正確性不靠行程內事件——取用 client 前核對快取內記載的版號與該列現值，不等即丟棄重建 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `ActivatedAt` | time.Time | - | `activated_at` | 成為現行世代的時刻 |
| `RetiredAt` | *time.Time | - | `retired_at`（omitempty） | 退役時刻；**NULL＝現行世代** |
| `CredentialsClearedAt` | *time.Time | - | `credentials_cleared_at`（omitempty） | 憑證撤銷時刻（`credential_mode='revoked'` 時非空） |

**索引**（DDL 於 `backend/internal/database/migration_evidence_offsite.go`）:
- `idx_offsite_profiles_current`＝**部分唯一索引**
  `CREATE UNIQUE INDEX idx_offsite_profiles_current ON offsite_profiles USING btree (singleton) WHERE (retired_at IS NULL)`
  ——現行世代至多一列。CHECK 把索引鍵釘成常數，故「未退役者至多一列」是**全域**保證。

**設計說明**:
- **現行世代是「至多一列（0 或 1）」而不是「恰一列」**。零現行世代是合法終局態——管理介面的
  「停止離機」把現行列填上 `retired_at` 而**不建新列**。零列因此有兩種語義，由帳冊區分：
  `offsite_profiles` 完全零列＝**從未設定**（「未設定＝行為完全不變」的機械保證只綁這一格）；
  有歷史世代而零現行世代＝**停用態**——不建上傳 worker、上傳佇列指標缺席，但取回子系統照常組裝、
  歷史物件仍可取回。
- **主鍵取 `generation_id` 而非指紋**：指紋是連線參數的函數，`s3 → gcs → 切回原 s3 參數`
  會算出與已退役列相同的值；以指紋為主鍵則第三個世代必然撞主鍵，改成「重啟舊列」
  又會把兩個時間世代及其**各自不同的憑證**合併成一列。取 `bigserial` 是沿本 repo 慣例
  （baseline 每張表皆 `id bigserial`，無 ULID／UUID 主鍵先例）；序列不回頭即天然滿足「不可重用」。
- **安全紅線**：`credentials_enc` 須登記於 `cipher_refs.go`（`RefOffsiteCredentials`）與
  `envelopeMigrationTargets`（AST 守衛 `envelope_targets_guard_test.go` 強制）。該清單同時驅動
  DEK 輪替重加密與退役 DEK 銷毀前的引用掃描——漏登會誤判零引用而銷毀仍在用的金鑰材料，
  屆時該世代憑證永久不可解、其遠端物件永不可取回。
- **env→DB 的一次性 seed 需要 codec**（段 2 才存在），故走 post-unseal 佇列；其執行期冪等標記
  `20260825_offsite_env_seeded` 借用 `schema_migrations` 表存放，由 `runtimeMarkerVersions`
  自 fail-close 判定中扣除（`migrations.go`）。標記語義為**「已完成評估」而非「已建立資料」**，
  且**隨資料庫備份一起還原**——「標記在而本表零列」是真實可達的部署狀態，其終局為「未設定」，
  只能經管理介面重新設定（見 `docs/ops/backup-and-restore.md` §4.4）。

**不得作出的宣稱**（本節與引用本節的文件一律避免）:
1. **世代表記的是連線參數，不是可用性**——bucket 被刪除、憑證在儲存端失效、網路不可達，取回一樣失敗；
   本表只保證失敗訊息能指出「哪個世代、哪個 provider、缺什麼」，不宣稱歷史物件必然取得回。
2. **指紋不是識別**——`profile_fingerprint` 可重複，任何「以指紋指認某個世代」的說法都是錯的；
   識別一律用 `generation_id`。

---

### 45. OffsiteObject（離機保管帳冊）

**表名**: `offsite_objects`
**檔案**: `backend/internal/model/offsite_object.go`
**建表方式**: **增量 migration `20260825_evidence_offsite`（非 baseline）**，與 `offsite_profiles` 同一條。
DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS`。

每個上傳目標一列，是遠端物件的**身分與狀態機**所在，同時**即是佇列**
（`state='pending'` 的部分索引就是取件查詢面）。**表所有權歸 `internal/offsite`**：
其他模組不得直接以 GORM 或 SQL 碰本表，只能經該包的帳冊方法取物件（資料邊界閘門盯著）。
`kind`／`origin`／`state` 的值域走應用層常數、**不加 CHECK**（加 CHECK 會動 baseline 具名 CHECK 的總量斷言，
而這三欄只由本包寫入）。

**建表 DDL（逐字，`backend/internal/database/migration_evidence_offsite.go`）**:

```sql
CREATE TABLE offsite_objects (
	id bigserial,
	kind character varying(16) NOT NULL,
	owner_id bigint NOT NULL,
	origin character varying(8) NOT NULL,
	provider character varying(8) NOT NULL,
	storage_generation_id bigint NOT NULL,
	bucket character varying(255) NOT NULL,
	object_key character varying(1024) NOT NULL,
	version_id character varying(255) NOT NULL,
	sha256 character varying(64) NOT NULL,
	size bigint NOT NULL,
	state character varying(20) NOT NULL,
	attempts bigint NOT NULL,
	lease_expiries bigint NOT NULL,
	next_attempt_at timestamp with time zone,
	lease_until timestamp with time zone,
	uploaded_at timestamp with time zone,
	error_code character varying(64) NOT NULL,
	created_at timestamp with time zone,
	updated_at timestamp with time zone,
	CONSTRAINT offsite_objects_pkey PRIMARY KEY (id)
)
```

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey;index:idx_offsite_objects_due,priority:3,where:state = 'pending'` | `-` | 主鍵 |
| `Kind` | string | `size:16;not null;uniqueIndex:uniq_offsite_objects_owner_generation,priority:1` | `-` | 上傳目標種類：`recording`（擁有者＝`sessions.id`）／`export`（擁有者＝`audit_export_jobs.id`） |
| `OwnerID` | uint | `not null;uniqueIndex:uniq_offsite_objects_owner_generation,priority:2` | `-` | 擁有者列的主鍵（依 `kind` 解讀；邏輯外鍵，不建 FK 約束） |
| `Origin` | string | `size:8;not null;index:idx_offsite_objects_due,priority:1,where:state = 'pending'` | `-` | 排入來源：`live`（會話結束／打包完成當下即排入）／`backfill`（回填掃描排入）。雙佇列配額的判準 |
| `Provider` | string | `size:8;not null` | `-` | 上傳當時的 provider；**冗餘的明文身分欄**（對帳與管理介面顯示直讀，免 join） |
| `StorageGenerationID` | uint | `not null;uniqueIndex:uniq_offsite_objects_owner_generation,priority:3` | `-` | 上傳當時的設定世代（→ `offsite_profiles.generation_id` 的邏輯外鍵，不建 FK 約束）。**取回一律以本欄取世代、用該世代自己的憑證與 driver**；對不到世代列時 fail-close 拒絕，不退回「用現行設定猜」 |
| `Bucket` | string | `size:255;not null` | `-` | 上傳當時的 bucket（設定世代變更後仍可指認） |
| `ObjectKey` | string | `size:1024;not null` | `-` | 物件 key |
| `VersionID` | string | `size:255;not null` | `-` | 儲存端回的版本識別；**參考性記錄**——有帶就記，任何路徑不依賴；非版本化的儲存桶為空字串 |
| `SHA256` | string | `column:sha256;size:64;not null` | `-` | **上傳當下**讀到的位元組的整檔 SHA-256。取回時以本值核對，不符即拒絕交付 |
| `Size` | int64 | `not null` | `-` | 上傳當下讀到的位元組數 |
| `State` | string | `size:20;not null;index:idx_offsite_objects_state` | `-` | 狀態機，七態（見下） |
| `Attempts` | int | `not null` | `-` | 上傳嘗試次數；達上限（5）即轉 `failed` |
| `LeaseExpiries` | int | `not null` | `-` | 租約到期回收次數；≥2 即卡死判準（不等到 `attempts` 上限） |
| `NextAttemptAt` | *time.Time | `index:idx_offsite_objects_due,priority:2,where:state = 'pending'` | `-` | 退避時點（退避表 1m／5m／15m／1h／6h） |
| `LeaseUntil` | *time.Time | `index:idx_offsite_objects_lease,where:state = 'uploading'` | `-` | 上傳中的租約；到期回收回 `pending` |
| `UploadedAt` | *time.Time | - | `-` | 上傳成功時刻（本機快取清除的計時起點） |
| `ErrorCode` | string | `size:64;not null` | `-` | 機器碼（`offsite.*`）。原始錯誤只進伺服器日誌——儲存端的錯誤字串可能夾帶端點、路徑甚至簽章材料 |
| `CreatedAt` | time.Time | - | `-` | 建立時間 |
| `UpdatedAt` | time.Time | - | `-` | 更新時間 |

**狀態機**（值域常數在 `backend/internal/offsite/state.go`，該檔是唯一事實源）:

```
pending → uploading → uploaded → local_purged
         ↘ failed（達重試上限）
           integrity_mismatch（取回驗證不符）
           foreign（設定世代已退役；只讀）
```

| `state` | 語義 |
|---|---|
| `pending` | 待上傳（本態＋`next_attempt_at` 就是取件查詢面） |
| `uploading` | 上傳中，持有租約 |
| `uploaded` | 已上傳並記帳（`sha256`／`size`／`uploaded_at`） |
| `failed` | 重試達上限；`error_code` 保留，可經管理介面手動重試 |
| `integrity_mismatch` | 取回時 SHA-256 或大小不符，已拒絕交付 |
| `foreign` | 所屬設定世代已退役（世代切換或停止離機）：**只讀**。不再上傳、不做本機快取清除（其遠端可達性已不由現行設定保證，本機副本可能是唯一可讀副本）；取回仍以該世代自己的憑證進行 |
| `local_purged` | 本機副本已因保留政策到期而清除；**遠端物件未被刪除** |

> 擁有表的 `offsite_status` 快取欄另含兩個**非帳冊態**的回填掃描分類——
> `skipped_missing`（`recording_path` 非空但本機檔讀不到）與 `skipped_expired`（已逾錄影保留期）
> ——這兩者**不建帳冊列**，故不出現在上表。快取欄的完整值域＝上表七態 ∪ 這兩者 ∪ 空字串。

**索引**（DDL 於 `backend/internal/database/migration_evidence_offsite.go`，四條）:
- `uniq_offsite_objects_owner_generation`＝**唯一索引** `(kind, owner_id, storage_generation_id)`
  ——同一擁有者在同一設定世代只追蹤一個物件，重傳更新同列；世代含在鍵內，故新世代可有新物件而舊世代的列不被覆蓋。
  排入帳冊時的冪等衝突目標。**不得以可重複的指紋取代世代識別**——「A→B→A」的第一與第三世代指紋相同，
  以它作鍵會把兩個世代的物件混為一談而在取回時拿到另一個世代的憑證。
- `idx_offsite_objects_due`＝**部分索引** `(origin, next_attempt_at, id) WHERE (state = 'pending')`——雙佇列取件。
- `idx_offsite_objects_lease`＝**部分索引** `(lease_until) WHERE (state = 'uploading')`——租約回收。
- `idx_offsite_objects_state`＝`(state)`——各態計數與失敗清單。

**設計說明**:
- **擁有表只留指標與快取**：`sessions`／`audit_export_jobs` 各加 `offsite_object_id` 與 `offsite_status`
  （見第 5、42 節）。所有決策邏輯只讀本表，快取只供列表與詳情頁免 join。
- 欄位刻意不帶 `gorm default` tag（沿 `AuditExportJob` 的既有取捨）：所有欄位由程式碼顯式賦值。

**不得作出的宣稱**（本節與引用本節的文件一律避免）:
1. **`sha256` 不是錄製當下的完整性證明**——它是**上傳當下**讀到的位元組的雜湊。本機檔在錄製到上傳
   之間的任何改動無從偵測（與稽核檢查點鏈、會話錄影大小欄同一揭露）。
2. **不得宣稱遠端物件等於磁碟最終內容**——上傳後的複驗只能偵測「上傳期間變了」；圖形錄影的收尾尾段
   寫在量測之後，其長尾差額不在射程內。
3. **儲存端的分段校驗值與本欄的整檔 SHA-256 不可比**——大檔走分段上傳時，儲存端計算的是分段雜湊的
   組合值（用於驗證傳輸完整性），與整檔雜湊在數學上不同一個東西。對帳一律用本欄，不要拿儲存端的
   校驗欄位去比。
4. **只追蹤 key 的目前內容**——重傳即覆寫同 key。版本歷史的有無、累積與清理全由部署方的儲存桶
   versioning 與 lifecycle 設定承擔（`version_id` 只是參考性記錄），產品不列舉、不清理、不依賴。
   同 key 被外力覆寫時，產品的防護**只到拒絕交付**（雜湊不符即 `integrity_mismatch`）；能否救回原內容
   取決於部署方的 versioning 與保留設定。
5. **帳冊是現況，稽核事件才是軌跡**——本表每列只保存目前狀態（狀態機是覆寫式的）；
   「什麼時候上傳的、什麼時候判定不符、什麼時候本機到期」的時序在保管鏈稽核事件裡。
   反過來說，帳冊狀態是權威，稽核列受稽核佇列同樣的滿載降級與丟棄計數約束。

---

### 46. RotationReportSchedule（輪替證據報告排程）

**表名**: `rotation_report_schedules`
**檔案**: `backend/internal/model/rotation_report_schedule.go`
**建表方式**: **增量 migration `20260903_rotation_evidence_report`（非 baseline）**——純新表、無加密欄、
無資料回填，DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS`。

一列一排程。排程觸發時建立一張種類為 `rotation_report` 的匯出工作單（第 42 節），
記錄區間為 `[period_anchor, 觸發時刻)`，申請者記為系統。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Name` | string | `size:128;not null;uniqueIndex` | `name` | 排程名。**全庫唯一**——它是報告封面與下載中心列上的人可讀識別，重名會使「這份報告是哪個排程產的」無法回答 |
| `Cron` | string | `size:64;not null` | `cron` | 標準 5 欄 cron，與改密計劃共用同一個解析器 |
| `Enabled` | bool | `default:true` | `enabled` | 啟用狀態 |
| `ScopeKind` | string | `size:16;not null` | `scope_kind` | 報告範圍種類：`all`／`node`／`plan` |
| `ScopeID` | uint | `not null` | `scope_id` | 範圍識別：`all` 時恆為 0，`node` 為資產節點 id，`plan` 為改密計劃 id。**與 `ScopeKind` 成對讀**，單看本欄無語義 |
| `RetentionDays` | int | `not null` | `retention_days` | 產物保留天數（1–3650）：打包完成時刻加本值即為工作單的到期時刻，逾期由既有的匯出產物清掃流程清除 |
| `Language` | string | `size:8;not null` | `language` | 報告語言（一份報告一種語言），值域同產品既有的伺服端文案語言 |
| `PeriodAnchor` | time.Time | `not null` | `period_anchor` | **下一份報告的記錄區間起點**。唯讀欄（API 送上來不採用）：建立排程時＝建立時刻，每次成功建單後＝該次觸發時刻，`cron` 被修改時＝修改時刻 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**索引**（DDL 於 `backend/internal/database/migration_rotation_evidence_report.go`）:
- `idx_rotation_report_schedules_name`＝**唯一索引** `(name)`（非 partial：本表無 `deleted_at`，排程為硬刪）。

**設計說明**:
- **`PeriodAnchor` 為什麼是持久欄位而非自 cron 推導**：cron 只說「何時觸發」，不說「上一次是什麼時候」。
  以「觸發時刻往回推一個週期」計算，任何一次錯過的觸發（服務重啟、主機停機）都會在區間上留下
  一段沒有任何報告涵蓋的空白，而**空白在報告上看不出來**。以錨點記起點，連續兩期必然首尾相接、
  不重疊也不漏。修改 `cron` 會使當期區間以修改時刻切開，這是刻意的：週期換了之後，舊週期的區間
  對讀報告的人已經沒有意義。「立即產出」視為提前的一期，同樣推進錨點；手動產出不碰任何排程的錨點。
- **本表是設定，不是證據**：它記的是「要產什麼報告」，產出的事實落在工作單與稽核日誌。
  排程的建立、修改與刪除各入稽核。
- **同一排程至多一張進行中的工作單**：建單時掃過該種類所有進行中的工作單，其篩選快照帶同一個
  排程識別即拒絕，回收斂錯誤。這道判定在服務層，不另設資料庫層約束。
  報告種類的去重鍵是種類加篩選雜湊（**不含申請者**），與證據包的每申請者去重是兩套判準。
- 範圍指向的節點或計劃被刪除時，本表不做級聯（無 FK 約束）：排程仍在，其產出的報告母體為空。
  這是刻意的——靜默刪掉一個排程比產出一份空報告更難察覺。

---

### 47. ChangeSecretBatch（以帳號為主軸的批次改密）

**表名**: `change_secret_batches`
**檔案**: `backend/internal/model/change_secret_batch.go`
**建表方式**: **增量 migration `20260905_account_batch_rotation`（非 baseline）**——純新表、無加密欄、
無資料回填，DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS`。同一條 migration 對
`change_secret_records` 加 `batch_id`（第 16 節）、對 `change_secret_candidates` 加 `batch_id`／`shared_group`（第 16b 節）。
增量 `20260906_credential_library_contract` 卸下本表的 `shared_group` 欄（共用關係的真相已是憑證本體）。

一列一次批次：管理員選一個帳號名、勾選多台資產或全部符合者，一次對它們改密。
與計劃並列而非隱藏的計劃——批次沒有排程、跑完即結束；記錄與候選以 `batch_id` 指回本列（`plan_id` 為 0）。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Username` | string | `size:100;not null;index` | `username` | 帳號名：目標集合＝掛在未刪除資產上、名為此值的未刪除帳號 |
| `PasswordMode` | string | `size:16;not null` | `password_mode` | `per_target`＝每個目標各自隨機；`shared`＝全部目標同一組新密碼 |
| `SharedCredentialOwnerKind` | string | `size:16;not null;default:global` | -（不序列化） | 整批同一組模式要新建的共用憑證歸屬種類：`global`｜`node`。建立批次時寫入，執行時以同一驗證重驗；升級前的批次為 `global`。增量 `20261031_change_secret_scope_columns` |
| `SharedCredentialOwnerNodeID` | *uint | - | -（不序列化） | 歸屬為 `node` 時的節點；其餘為 NULL。增量 `20261031_change_secret_scope_columns` |
| `PasswordLength` | int | `default:16` | `password_length` | 密碼策略：長度（語義與計劃相同） |
| `PasswordIncludeSymbol` | bool | `default:true` | `password_include_symbol` | 密碼策略：是否含符號 |
| `PasswordExcludeAmbiguous` | bool | `default:true` | `password_exclude_ambiguous` | 密碼策略：是否排除易混淆字元 |
| `TargetCount` | int | `not null;default:0` | `target_count` | 建立時解析到的目標數 |
| `SuccessCount` | int | `not null;default:0` | `success_count` | 結果計數：成功 |
| `FailedCount` | int | `not null;default:0` | `failed_count` | 結果計數：失敗 |
| `UnverifiedCount` | int | `not null;default:0` | `unverified_count` | 結果計數：未驗證 |
| `SkippedCount` | int | `not null;default:0` | `skipped_count` | 結果計數：略過 |
| `Status` | string | `size:16;not null` | `status` | `running`／`completed` |
| `RequestedBy` | uint | - | `requested_by` | 發起者 id |
| `RequestedByName` | string | `size:100` | `requested_by_name` | 發起者名字快照（使用者可能隨後改名或刪除） |
| `StartedAt` | time.Time | - | `started_at` | 開始時刻 |
| `FinishedAt` | *time.Time | - | `finished_at` | 完成時刻；執行中為空 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**索引**（DDL 於 `backend/internal/database/migration_account_batch_rotation.go`）:
- `idx_change_secret_batches_username`＝`(username)`：看板與最近批次列表都以帳號名為軸。
- `idx_change_secret_records_batch_id`＝`change_secret_records (batch_id)`：單一批次的逐目標記錄查詢。

**設計說明**:
- **不存任何密碼**：`shared` 模式的那組密碼只存在於執行期記憶體與各目標的候選列（信封加密），
  批次結束後系統內不再有它的第二份副本。四種計數於全部目標處理完後一次寫入。
- **為什麼是獨立實體而非臨時計劃**：臨時計劃會在計劃列表閃現、報告的「涵蓋計劃」必須排除它、
  刪除後記錄的 `plan_id` 指向不存在的計劃；每一處都要加特判。獨立一張表的代價是兩欄與一張表。
- **`shared` 模式會建立一筆具名共用憑證**（名稱由操作者於送出前提供，沿共用憑證的唯一性檢核）：
  成功提交的目標改綁到它並就位同一個密文版本，於是憑證庫、帳號列表與輪替證據報告的共用標記
  同出一源。**憑證名稱不落在本表**——名稱只在「建立批次 → 執行批次」這一次呼叫之間需要，
  批次列不是憑證關係的真相來源；行程中途被砍後的承接（重試轉正、掛載數重估）由候選列上的
  憑證快照承擔。批次在行程中途被砍時會留下一筆零掛載的共用憑證，那是合法的待用狀態。
- 本表是處置動作的彙總，不是證據：逐台的事實落在改密記錄與帳號變更稽核。

---

### 48. Credential（憑證本體）

**表名**: `credentials`
**檔案**: `backend/internal/model/credential.go`
**建表方式**: **增量 migration `20260906_credential_library`（非 baseline）**——建表、四條索引，
並於同一交易把既有帳號列上的內嵌密文轉為專用憑證。DDL 沿 baseline 紀律：無條件、無 `IF NOT EXISTS`。

登入秘密的唯一真相。資產帳號列只以外鍵引用之（見第 3b 節）。

**為什麼憑證要自成一張表**：登入秘密原本內嵌在資產帳號列上，同一組秘密掛在多台主機時系統只能
各存一份副本，於是「這組秘密被哪些主機使用」無從回答，整組改密也無從表達。憑證獨立成表之後，
帳號列退化為掛載列，共用關係由 `scope` 與掛載列直接表達，可命名、可檢視、可整組輪替。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `Name` | *string | `size:128` | `name` | 共用憑證的名稱，必填且唯一；**專用為 NULL**（不是空字串）。專用的顯示名由「資產名 / 帳號名」計算，不落庫 |
| `Scope` | string | `size:16;not null` | `scope` | `dedicated`＝恰一掛載、隨掛載建立與刪除；`shared`＝具名、可掛多台、整組輪替的對象 |
| `Username` | string | `size:100;not null;index` | `username` | 登入帳號名，沿用既有的帳號名驗證規則。共用憑證建立後不可改（改名等於讓每一台掛載的登入身分同時變動，而遠端主機上的帳號並不會跟著改） |
| `SecretType` | string | `size:16;not null` | `secret_type` | `password`／`ssh_key`。**不新增 token 值域**：K8s 的 token 存密碼欄，顯示層依協定族呈現即可；多一個值域會讓改密引擎多一條永遠走不到的分支 |
| `AuthMethod` | string | `size:20;not null;default:sql` | `auth_method` | 認證類型：`sql`｜`domain`。1.0 只接受 `sql`，`domain` 由驗證層明確拒絕 |
| `ProtocolFamily` | string | `size:16;not null` | `protocol_family` | `ssh`／`windows`／`vnc`／`database`／`k8s`：掛載時與資產協定比對相容性。**憑證自持而非由成員推導**——零掛載的新建共用憑證無成員可推導，而資產表單的「只列此協定可用的憑證」正需要在那個時候就能過濾。`windows` 涵蓋 RDP 資產與走 Windows OpenSSH 改密的 SSH 資產 |
| `Note` | string | `size:255` | `note` | 備註。存量轉換判定為不一致的隱性群組，其成員憑證的本欄前置固定機器碼標記 `[MIGRATION_GROUP_MISMATCH:<群組值>]`（可搜尋，admin 可自行清除） |
| `CurrentVersionID` | *uint | - | `current_version_id` | 現行版本：最後一次全組收斂完成的版本，或操作者宣告密文時直接指向的版本。NULL＝尚無任何密文 |
| `PendingVersionID` | *uint | - | `pending_version_id` | 本次整組輪替的目標版本；同一憑證同時至多一個 |
| `ActiveRotationID` | *uint | - | `active_rotation_id` | 非空＝輪替進行中。列鎖之外的第二道判定：掛載、卸載、直接寫入密文、範圍轉換、刪除與再輪替一律先取列鎖再讀本欄 |
| `RotationEpoch` | int64 | `not null;default:0` | `rotation_epoch` | 每次啟動輪替遞增；成員列快照此值——同一憑證的兩輪輪替若只靠輪替識別區分，事後查詢分不出成員列屬於哪一代 |
| `OwnerKind` | *string | `size:16` | `-`（以 `ownership.kind` 投影） | 管理歸屬：`global`（只有全域主體能管理與掛載）、`node`（歸屬一個節點，節點本身或其祖先在指派範圍內者可管理）、`asset`（專用憑證，依其掛載的資產判定：任一掛載的資產在範圍內即可見，單筆管理判定取最早建立的那一筆掛載）。**與 `Scope` 是兩件事**：`Scope` 是共用／專用，歸屬回答「誰能管理」；共用憑證為 `global` 或 `node`，專用憑證恆為 `asset`。升級前的列為 NULL，由增量 migration 回填；之後每個建立與改歸交易都在同一交易內寫入，不以 GORM hook 補預設 |
| `OwnerNodeID` | *uint | - | `-`（以 `ownership.node_id` 投影） | `OwnerKind=node` 時必填，其餘為空。無外鍵：節點刪除時由節點刪除交易承接歸屬，不靠 cascade |

**索引**（DDL 於 `backend/internal/database/migration_credential_library.go`）:
- `credentials_pkey`＝`(id)`。
- `idx_credentials_deleted_at`＝`(deleted_at)`：軟刪欄沿既有慣例掛索引。
- `idx_credentials_username`＝`(username)`：清單以帳號名完全相等比對。
- `idx_credentials_scope_deleted_at`＝`(scope, deleted_at)`：清單過濾以範圍為軸，且一律排除軟刪列。
- Partial unique index `idx_credentials_shared_name`＝`(name) WHERE scope = 'shared' AND deleted_at IS NULL`
  ——專用的 NULL 名稱不入索引故不互撞；排除軟刪列使名稱在刪除後可立即重用。
- `idx_credentials_owner`＝`(owner_kind, owner_node_id)`（增量 `20261029_credential_ownership` 加入，DDL 於 `backend/internal/database/migration_credential_ownership.go`）：清單的歸屬篩選與範圍集合述詞以歸屬為軸。

**無外鍵、無 CHECK**：值域由服務層與 model 常數承擔，沿本庫既有慣例。

---

### 49. CredentialSecretVersion（憑證的密文版本）

**表名**: `credential_secret_versions`
**檔案**: `backend/internal/model/credential.go`
**建表方式**: 同上，增量 `20260906_credential_library`

**已建立的列不得 UPDATE**：變更秘密一律新增版本。掛載的就位版本之所以能表達「這台用舊版、
那台用新版」，前提正是舊版列的密文原封不動；就地覆寫會讓尚未就位的主機失去可用的秘密。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CredentialID` | uint | `not null;uniqueIndex:idx_credential_secret_versions_no,priority:1` | `credential_id` | 所屬憑證 |
| `VersionNo` | int | `not null;uniqueIndex:…,priority:2` | `version_no` | 該憑證內遞增的版本序號（自 1 起） |
| `SecretType` | string | `size:16;not null` | `secret_type` | `password`／`ssh_key` |
| `PasswordEnc` | string | `type:text` | `-` | 信封加密密碼，**絕不出站** |
| `PrivateKeyEnc` | string | `type:text` | `-` | 信封加密 SSH 私鑰，同上 |
| `PublicKey` | string | `type:text` | `public_key` | 這一版私鑰對應的公鑰，authorized_keys 行的型別與 base64 兩段、不含註解（公鑰非機密，明文保存）。寫入私鑰的每條路徑在建立版本時填入（人工輸入、平台產生、改密與輪替轉正）；只改密碼而私鑰原樣沿用時一併沿用；換了私鑰絕不沿用舊值。空值＝這一版沒有私鑰，或公鑰未知（升級前寫入、寫入當下無法由私鑰取得，或私鑰是公鑰無法由私鑰本體確定的 DSA），不得以其他版本的公鑰代替。對外的公鑰指紋 `private_key_fingerprint` 由此欄計算，不解密私鑰；列本身不直接作為 API 回應 |
| `PreviousPublicKey` | string | `type:text` | `previous_public_key` | 本系統先前推送的公鑰行；空值＝先前無系統推送鑰 |
| `CreatedReason` | string | `size:16;not null` | `created_reason` | 這一版從哪來：`manual`（操作者宣告）／`rotation`（系統改密產生）／`migration`（既有帳號資料轉換時原樣搬入）／`detach`（單台脫離共用時產生）／`generated`（設定堡壘機專用帳號時由平台產生的金鑰） |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |

**索引**:
- `credential_secret_versions_pkey`＝`(id)`。
- Unique index `idx_credential_secret_versions_no`＝`(credential_id, version_no)`。

**安全紅線**: `password_enc`／`private_key_enc` 必須與 model **同版**登記於
`envelopeMigrationTargets`（`backend/internal/modules/keyvault/envelope_migration_service.go`）——
該清單同時驅動 DEK 輪替重加密與退役金鑰銷毀前的引用掃描，漏登會使銷毀前掃描看不見本表密文而
誤判零引用，該欄資料即永久不可解。AST 守衛 `envelope_targets_guard_test.go` 強制此約束。

---

### 50. CredentialRotation（一次輪替）

**表名**: `credential_rotations`
**檔案**: `backend/internal/model/credential.go`
**建表方式**: 同上，增量 `20260906_credential_library`

一列一次輪替（整組或拆分）。

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CredentialID` | uint | `not null;index` | `credential_id` | 目標憑證 |
| `Epoch` | int64 | `not null` | `epoch` | 啟動當下憑證的 `rotation_epoch` 快照 |
| `Mode` | string | `size:16;not null` | `mode` | `group`＝整組換到同一組新秘密；`split`＝各掛載各自產生新秘密，收斂後各自成為專用憑證 |
| `TargetVersionID` | *uint | - | `target_version_id` | 整組模式的目標版本；拆分模式為 NULL（每台目標不同） |
| `Status` | string | `size:16;not null` | `status` | `running`／`completed`／`abandoned` |
| `RequestedBy` | uint | - | `requested_by` | 發起者 id |
| `RequestedByName` | string | `size:100` | `requested_by_name` | 發起者名字快照（使用者可能隨後改名或刪除） |
| `PasswordLength` | int | `default:16` | `password_length` | 密碼策略：長度（語義與改密計劃相同） |
| `PasswordIncludeSymbol` | bool | `default:true` | `password_include_symbol` | 密碼策略：是否含符號 |
| `PasswordExcludeAmbiguous` | bool | `default:true` | `password_exclude_ambiguous` | 密碼策略：是否排除易混淆字元 |
| `StartedAt` | time.Time | - | `started_at` | 開始時刻 |
| `FinishedAt` | *time.Time | - | `finished_at` | 結束時刻；進行中為 NULL |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**索引**: `credential_rotations_pkey`＝`(id)`；`idx_credential_rotations_credential_id`＝`(credential_id)`
（輪替史以憑證為軸查詢）。

**放棄不回滾**：`abandoned` 只表示停止自動化——已就位者不改回舊密、不刪候選、對遠端零額外操作。
回滾要先登入那台機器，而「放棄」這個動作的意思正是不再對它下手。未就位的成員以逐台補跑收斂。

---

### 51. CredentialRotationMember（輪替的逐掛載成員）

**表名**: `credential_rotation_members`
**檔案**: `backend/internal/model/credential.go`
**建表方式**: 同上，增量 `20260906_credential_library`；增量 `20261027_credential_host_identity` 加主機身分綁定八欄與派送標記

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `RotationID` | uint | `not null;uniqueIndex:idx_credential_rotation_members_target,priority:1` | `rotation_id` | 所屬輪替 |
| `AccountID` | uint | `not null;uniqueIndex:…,priority:2` | `account_id` | 掛載列 id |
| `CredentialID` | uint | `not null` | `credential_id` | 快照欄：本輪執行當下的憑證 |
| `Username` | string | `size:100` | `username` | 快照欄：當下的登入帳號名 |
| `AssetID` | uint | `not null` | `asset_id` | 快照欄：當下的資產 |
| `AssetName` | string | `size:128` | `asset_name` | 快照欄：當下的資產名 |
| `FromVersionID` | *uint | - | `from_version_id` | 本輪開始時該掛載的就位版本；NULL＝當時尚無就位版本 |
| `TargetVersionID` | *uint | - | `target_version_id` | 本成員要就位的版本 |
| `State` | string | `size:24;not null` | `state` | 七值：`queued`／`changing`／`changed_unverified`／`applied`／`retry_wait`／`terminal_failed`／`abandoned` |
| `AttemptCount` | int | `default:0` | `attempt_count` | 嘗試次數 |
| `NextAttemptAt` | *time.Time | - | `next_attempt_at` | 下次嘗試時刻（重試排程掃描鍵） |
| `LastError` | string | `size:64` | `last_error` | 機器可讀的失敗原因碼；**不落任何秘密材料或主機回應原文** |
| `RecoveryAlertedAt` | *time.Time | - | `-` | 首次進入失權後有限驗證、發出告警的時刻；NULL＝尚未發過。增量 `20261023_credential_recovery_alert` |
| `HostKeyBinding` | string | `size:16;not null;default:'legacy'` | `-` | 主機身分綁定狀態：`legacy`（升級前建立，沒有歷史身分）、`pending`（新版建立，尚未完成任何金鑰交換）、`bound`（已綁定）。新版建立的列為 `pending`；既有列因欄位預設而為 `legacy`。增量 `20261027_credential_host_identity` |
| `HostKeyTransport` | string | `size:16;not null;default:''` | `-` | 綁定當時的傳輸種類：`ssh`、`winrm`；`bound` 之前為空字串 |
| `HostKeyRecordID` | uint | `not null;default:0` | `-` | 綁定當時 `asset_host_keys` 自身列的 ID；`bound` 之前、以及 `winrm` 為 0 |
| `HostKeyAlgorithm` | string | `size:64;not null;default:''` | `-` | 綁定當時的主機金鑰演算法 |
| `HostKeyFingerprint` | string | `size:128;not null;default:''` | `-` | 綁定當時的主機金鑰指紋 |
| `HostKeyGeneration` | int64 | `not null;default:0` | `-` | 綁定當時 `asset_host_keys.trust_generation` 的值 |
| `HostKeyBoundAt` | *time.Time | - | `-` | 綁定時刻；`bound` 之前為 NULL |
| `HostIdentityAlertedKey` | *string | `size:64` | `-` | 已為哪個「身分狀態」寫過停止審計並通知的去重鍵；NULL＝從未寫過。去重鍵與審計在同一交易內推進 |
| `SecretSentAt` | *time.Time | - | `-` | 派送標記：本成員的目標秘密第一次進入「可能已在遠端生效或結果不可知」的時刻；NULL＝沒有此類證據。**單調**：只會由 NULL 寫成時刻，沒有任何路徑寫回 NULL，已有值不覆寫。增量 `20261027_credential_host_identity` |
| `AppliedAt` | *time.Time | - | `applied_at` | 就位時刻 |
| `CreatedAt` | time.Time | - | `created_at` | 建立時間 |
| `UpdatedAt` | time.Time | - | `updated_at` | 更新時間 |

**索引**: `credential_rotation_members_pkey`＝`(id)`；Unique index
`idx_credential_rotation_members_target`＝`(rotation_id, account_id)`——一次輪替內一個掛載只有一列成員，
逐台補跑重用同一列而不疊加第二筆。

**設計說明**:
- **四個快照欄（憑證、帳號名、資產、資產名）是刻意的冗餘**：拆分收斂後掛載列會改指向別的憑證，
  歷史查詢若只靠 `account_id` 回頭 join，讀到的是「現在」的憑證與帳號名，而不是那一輪動的是誰。
- **只有轉入 `applied` 會改寫掛載的就位版本**，其餘六個狀態一律不動。遠端是否收下新秘密未知時，
  提前改指等於謊稱新版已生效：該台既連不上，畫面上也看不出原因。這條不變式由狀態機的
  單一轉移入口承擔。
- **重試排程只推進「進行中」那一輪**裡處於 `retry_wait` 或 `changed_unverified` 且已到嘗試時刻的成員。
  `terminal_failed` 與 `abandoned` 要由操作者顯式補跑——自動重排會讓一台確定改不動的機器被
  無限期反覆嘗試。
- **派送標記 `secret_sent_at` 的寫入時機**：成員狀態轉入 `changed_unverified`、轉入 `applied`，或由 `changing` 直接收束為 `abandoned` 時，與狀態轉移在同一個 UPDATE 內以 `COALESCE(secret_sent_at, now)` 寫入；乾淨失敗（`changing` 轉 `retry_wait`／`terminal_failed`）不寫。因此它是「可能已送出」的持久證據，不隨成員之後的狀態回頭而清除。
- **主機身分綁定**：新版建立的成員為 `pending`。派送前的分流依證據決定路線：`pending`，或 `bound`／`legacy` 且派送標記為 NULL，走首次派送並綁定（寫入以條件式 UPDATE 在 `state = 'changing'` 且上述條件下進行，受影響列須恰為 1）；已 `bound` 且派送標記非空，沿原快照比對、不重綁；`legacy` 且派送標記非空，或整組模式下該帳號已有候選列，沒有可比對的歷史身分而秘密已送出或結果未知，撥號前停止。拆分模式不看候選列（起始交易就替每個成員建好候選，乾淨失敗也不刪，存在與否都不是送出證據）。WinRM 沒有金鑰交換，只寫傳輸為 `winrm`、其餘快照欄為零值的綁定證據，之後不做主機金鑰比對。

---

### 52. GroupRoleMapping（外部群組對角色的映射規則）

**表名**: `group_role_mappings`
**檔案**: `backend/internal/model/group_role_mapping.go`
**建表方式**: **增量 `20260908_group_role_mapping`（非 baseline）**，含 CHECK
`chk_group_role_mapping_source`（兩條來源外鍵恰一非空）與兩條排除軟刪列的部分唯一索引

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `CreatedAt` / `UpdatedAt` | time.Time | - | `created_at` / `updated_at` | 時間戳 |
| `DeletedAt` | gorm.DeletedAt | `index` | `-` | 軟刪除 |
| `LDAPDirectoryID` | *uint | `uniqueIndex:idx_group_role_mappings_ldap,where:deleted_at IS NULL` | `ldap_directory_id,omitempty` | 目錄來源（外鍵 → `ldap_directories`）；與 `OIDCProviderID` 恰一非空 |
| `OIDCProviderID` | *uint | `column:oidc_provider_id;uniqueIndex:idx_group_role_mappings_oidc,where:deleted_at IS NULL` | `oidc_provider_id,omitempty` | 身分提供者來源（外鍵 → `oidc_providers`）；同上 |
| `MatchValue` | string | `size:500;not null;uniqueIndex:…（兩條）` | `match_value` | 群組的比對值，**原樣存、不做正規化**，亦不另存正規化欄 |
| `RoleID` | uint | `not null;uniqueIndex:…（兩條）` | `role_id` | 命中該群組時賦予的角色（外鍵 → `roles`） |
| `ExternalGroupID` | uint | `not null` | `external_group_id` | `20260930_identity_group_mappings` 新增，外鍵 → `external_groups`，與舊來源及比對值欄保持一致 |
| `Enabled` | bool | `not null;default:true` | `enabled` | 停用的規則於重算時視同不存在（不刪規則即可暫停一條映射） |
| `CreatedBy` | uint | `not null` | `created_by` | 建立這條規則的管理者（外鍵 → `users`） |
| `Role` | *Role | `foreignKey:RoleID` | `role,omitempty` | 關聯（Preload 用；管理端列表要顯示角色名） |

**索引與約束**:
- `group_role_mappings_pkey`＝`(id)`；`idx_group_role_mappings_deleted_at`＝`(deleted_at)`。
- `idx_group_role_mappings_ldap`＝`UNIQUE (ldap_directory_id, match_value, role_id) WHERE deleted_at IS NULL`、
  `idx_group_role_mappings_oidc`＝同形但以 `oidc_provider_id` 為首欄。同一來源的同一比對值不得
  重複映射到同一角色；排除軟刪列使刪掉的規則不佔位、同一條可以再建回來。
- CHECK `chk_group_role_mapping_source`：兩條來源外鍵的非空個數等於 1。

**設計說明**:
- **兩條可空外鍵加 CHECK，而不是「來源種類欄＋通用識別欄」的多型鍵**：多型鍵掛不上真外鍵，
  來源被刪除之後規則會指向一個不存在的識別，而沒有任何東西會發現。來源種類由哪一欄非空推導，不另存。
- **CHECK 只在 PostgreSQL 生效**（單元測試的 sqlite 建表走 GORM 標籤，不含 inline CHECK），
  故來源互斥**同時在服務層驗證**一次。
- **比對值原樣存**：目錄側是群組的辨識名稱，比對時兩邊各自解析成結構再比（屬性型別不分大小寫、
  屬性值分大小寫）；提供者側是該提供者宣告裡的字面值，逐字比對。另存一份正規化值等於在兩種
  比對規則之外再造一套，而它必然與其中一種不一致。
- **`created_by` 進資料而不是只留稽核列**：映射到管理員角色是特權賦予路徑，「誰開的」必須
  在規則本身回答得出來。
- **來源刪除的相依**：仍有規則掛著的目錄或提供者不可刪除（服務層回衝突），先移除規則再刪來源。

### 52a. 外部群組字典與逐規則支持（`20260930_identity_group_mappings`）

`external_groups` 以來源二選一外鍵與原始 `match_value` 唯一識別外部群組；`note varchar(200)` 是兩類規則共用的顯示備註。LDAP 與 OIDC 各有 `(source_id, match_value)` 唯一索引。`group_role_mappings.external_group_id` 指向字典，原 `match_value` 與來源欄維持舊契約並由交易校驗一致。

`group_user_group_mappings` 保存來源、`external_group_id`、目標 `user_group_id`、`enabled`、`created_by`、時間與軟刪欄；未刪規則的 `(external_group_id,user_group_id)` 唯一。來源、字典、目標群組與建立者均有外鍵。規則與字典來源不一致由服務交易檢查。

`user_role_mapping_rule_supports` 的主鍵是 `(user_id,role_id,channel,rule_id)`；`user_group_mapping_rule_supports` 的主鍵是 `(user_id,user_group_id,channel,rule_id)`。兩表均有使用者、目標及規則外鍵，並建立 `(rule_id,user_id)`、`(channel,user_id)` 索引；群組支持另有 `(user_group_id,user_id)` 索引。`user_role_mappings` 保持逐通道聚合投影，`user_group_members` 是有效成員投影；逐規則支持決定停用或刪除規則時要收回哪些列。規則軟刪後的歷史列仍引用字典，故字典只在無任何歷史規則引用時刪除。

遷移將既有角色規則去重建字典；舊角色映射事實依同來源、同角色的所有啟用規則建立支持。無啟用規則者撤除舊事實並記遷移稽核；遷移本身不推進憑證世代或撤刷新憑證。舊使用者群組成員全部標為手動。服務停妥及備份後由新版啟動執行遷移，失敗整筆回滾。

---

### 53. UserRoleMapping（映射事實）

**表名**: `user_role_mappings`
**檔案**: `backend/internal/model/user_role_mapping.go`
**建表方式**: **增量 `20260908_group_role_mapping`（非 baseline）**，複合主鍵
`(user_id, role_id, channel)`，兩條外鍵 → `users(id)`／`roles(id)`；**除主鍵外不另建索引**

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `UserID` | uint | `primaryKey;autoIncrement:false` | `user_id` | 帳號；複合主鍵之一 |
| `RoleID` | uint | `primaryKey;autoIncrement:false` | `role_id` | 角色；複合主鍵之一 |
| `Channel` | string | `primaryKey;size:64` | `channel` | 登入途徑，形如「種類:來源識別」（`directory:1`／`provider:3`）；複合主鍵之一 |
| `MatchedAt` | time.Time | `not null` | `matched_at` | 最近一次重算認定這筆映射的時間 |

無 `created_at`／`deleted_at`：本表是「最近一次重算後的認定」，不是歷史帳；歷史在稽核列裡。

**設計說明**:
- **本表是逐通道聚合投影**；逐規則事實源為 `user_role_mapping_rule_supports`。有效角色集＝角色指派關聯表的手動列，聯集本表去重後的角色；
  `user_roles.source` 是由兩者推導的投影，不一致時以本表為準。
- **通道必須進主鍵**。關聯表的主鍵是（角色，帳號），同一個角色被兩條途徑同時命中時，
  單一個通道欄只表達得了其中一條。不分通道的後果是具體的：同一人交替經兩條途徑登入時，
  每次登入都會清掉對方認定的列、每次都被判為有效角色集縮減，於是每次都推進憑證世代把
  對方的會話踢下線。分通道之後，某通道的重算只動 `channel` 等於該值的列。
- **通道值只由單一產生點組出**（`model.RoleMappingChannel(kind, sourceID)`，反向解析
  `model.ParseRoleMappingChannel`）。兩處各自拼字串而其中一處少了前綴時，重算會把另一條
  途徑的列當成自己的而清掉，症狀是「登入之後角色莫名消失」，且只在同時用了兩條途徑的帳號上出現。
- **除主鍵外不另建索引**：兩種讀法都是主鍵前綴查詢（取某帳號某通道的全部列、取某帳號的全部列）。
  以角色反查帳號不是本表的用途——那是角色指派關聯表的工作。
- **一次重算收回的判準**：某通道重算後不再命中的角色要收回；本次命中集為空時，該通道的列
  **全數刪除**，不以「不在清單內」的條件表達——兩種方言都不接受空的清單條件，而 ORM 對空清單
  產生的形式不報錯也不匹配任何列，於是「全部撤除」會靜默變成「什麼都沒做」。
- **有效角色集真的變小才推進憑證世代**：純追加不推進；把一個並存態的角色解除一半（例如管理者
  收回手動指派，但映射仍命中）也不推進，因為那個角色本來就還在有效集裡。

---

### 54. PolicyGroup（政策組）

**表名**: `policy_groups`
**檔案**: `backend/internal/model/policy_group.go`
**建表方式**: **增量 `20260909_policy_groups`（非 baseline）**，主鍵為組代號字串；無索引、無 CHECK

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `Code` | string | `primaryKey;size:64` | `code` | 組代號（人可讀字串），主鍵 |
| `Name` | string | `size:200;not null` | `name` | 組名稱 |
| `Source` | string | `size:16;not null` | `source` | 來源，決定可寫範圍：`builtin`（內建，內容隨產品版本發布）／`custom`（機構自建） |
| `Enabled` | bool | `not null;default:true` | `enabled` | 生效開關。**內建組的開關也由機構決定**，產品升級不得改動它 |
| `Version` | string | `size:32;not null;default:''` | `version` | 內建組的內容版本（規範文本自身的版本標示）；自建組留空 |
| `Locale` | string | `size:16;not null;default:''` | `locale` | 自建組的原文語言標示；內建組留空 |
| `CreatedAt` / `UpdatedAt` | time.Time | - | `created_at` / `updated_at` | 時間戳 |

**設計說明**:
- **主鍵是組代號而不是流水號**：條文、要求與備註三張表都以組代號掛靠，而組代號同時是對外
  引用的識別（報告與稽核記錄都引它）。換成流水號會讓同一個內建組在重建資料庫後拿到不同的
  識別，既有引用即失效。
- **`version` 與 `locale` 皆以空字串而非 NULL 表達「這一類的組不帶這個欄位」**：與 NULL 的
  「未知」不同，兩態並存只會多出一個沒有意義的第三態。
- `enabled` 預設 true：全新安裝時內建組即生效。
- **無軟刪除欄**：刪除自建組是真刪，並在同一交易內連帶清除其條文、要求與備註。

---

### 55. PolicyClause（政策組內的條文）

**表名**: `policy_clauses`
**檔案**: `backend/internal/model/policy_group.go`
**建表方式**: **增量 `20260909_policy_groups`（非 baseline）**，複合主鍵 `(group_code, clause_no)`；
除主鍵外不另建索引、無 CHECK

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `GroupCode` | string | `primaryKey;size:64` | `group_code` | 所屬政策組的代號；複合主鍵之一（**無 FK**） |
| `ClauseNo` | string | `primaryKey;size:64` | `clause_no` | 條號（條文在該組內的自然識別）；複合主鍵之一 |
| `Title` | string | `size:300;not null` | `title` | 條文標題 |
| `Summary` | string | `type:text;not null;default:''` | `summary` | 條文摘要（可留空） |
| `Kind` | string | `size:32;not null` | `kind` | 條文型別：`setting`／`self_attested`／`builtin_protection`（見下） |
| `RemovedInVersion` | string | `size:32;not null;default:''` | `removed_in_version` | 該條文已於哪一個內容版本自規範中消失；空字串＝仍存在 |
| `CreatedAt` / `UpdatedAt` | time.Time | - | `created_at` / `updated_at` | 時間戳 |

**`kind` 三值**:

| 值 | 語義 | 可否掛要求 |
|---|---|---|
| `setting` | 設定要求：條文指向一到多個安全設定鍵並帶要求值，系統據以判定 | 是（至少一條） |
| `self_attested` | 由機構自行確認：不指向任何設定鍵，系統只呈現不判定 | 否 |
| `builtin_protection` | 系統內建保護：產品無條件提供，沒有可調的設定值 | 否 |

**設計說明**:
- **後兩種型別是兩件事**：`self_attested` 的責任在機構，`builtin_protection` 的責任在產品本身。
  兩者都不產生鍵層判定，但把它們混為一談，會讓閱讀者以為機構還得為產品已經承擔的事再做
  一次確認。`builtin_protection` 型不得掛要求——掛得上就表示它是可調的，那該寫成設定要求型。
- **`removed_in_version` 的語義是「升級只標記不刪列」**：機構可能已在這條上寫了備註或做過
  人工確認，刪列會讓那些記錄失去掛靠對象。標記後判定與對照不再計入本條，但管理頁仍看得到它；
  過濾與否交給呼叫端決定。
- **`kind` 欄寬 32 而非 16**：型別值是可讀的識別字，最長的一個已經 18 個字元，
  而寫不下時 PostgreSQL 是整筆寫入失敗，不是截斷。

---

### 56. PolicyClauseControl（條文對單一設定鍵的要求）

**表名**: `policy_clause_controls`
**檔案**: `backend/internal/model/policy_group.go`
**建表方式**: **增量 `20260909_policy_groups`（非 baseline）**，
`idx_policy_clause_controls_group_key`＝`UNIQUE (group_code, policy_key)`；無 CHECK

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵（`bigserial`） |
| `GroupCode` | string | `size:64;not null;uniqueIndex:idx_policy_clause_controls_group_key,priority:1` | `group_code` | 所屬政策組（**無 FK**） |
| `ClauseNo` | string | `size:64;not null` | `clause_no` | 所屬條文的條號 |
| `PolicyKey` | string | `size:64;not null;uniqueIndex:idx_policy_clause_controls_group_key,priority:2` | `policy_key` | 要求指向的安全設定鍵。**指向的是設定鍵的定義（在程式碼裡）而非 `security_policies` 的資料列**——沒有政策列時該鍵以出廠預設參與判定 |
| `Comparator` | string | `size:16;not null` | `comparator` | 比較方式：`min`／`max`／`equals`／`review`，內建組另有 `signoff_record`（見下），合法值域依鍵型別受限 |
| `ExpectedValue` | string | `type:text;not null` | `expected_value` | 要求值，以字串存放（型別語義由設定鍵的定義決定，與設定值本身同一套）；`review` 時為空字串 |
| `ReferenceOnly` | bool | `not null;default:false` | `reference_only` | 要求值是參考值而非規範明定值，為真時該要求產生「待人工確認」而不是符合或偏離 |
| `CreatedAt` / `UpdatedAt` | time.Time | - | `created_at` / `updated_at` | 時間戳 |

**`comparator` 五值**:

| 值 | 語義 | 適用的鍵型別 |
|---|---|---|
| `min` | 現值須不小於要求值 | 整數 |
| `max` | 現值須不大於要求值 | 整數 |
| `equals` | 現值須等於要求值 | 開關、選項 |
| `review` | 條文涉及這個鍵但**未定值**，要求值留空 | 整數、開關、選項 |
| `signoff_record` | 以每日簽核的運作紀錄判定：開關須為 `true`，且近 30 天沒有應簽而未簽的日子；累計未滿 7 天或取不到紀錄時判「資料不足」。**只供內建組**（目前即 PCI DSS 的 10.4.1），自建組的寫入端拒收；要求值固定 `true` | 僅 `daily_review_enabled` |

升級時內建組的種子同步把 PCI DSS 10.4.1 由 `equals` 改為 `signoff_record`（14 字元，欄寬 16 內；
逐鍵 upsert，機構對該條文的備註與確認不受影響）。

**索引與約束**:
- `policy_clause_controls_pkey`＝`(id)`。
- `idx_policy_clause_controls_group_key`＝`UNIQUE (group_code, policy_key)`：**同一組內同一個鍵
  只能有一條要求**。缺了它，同組出現兩條彼此矛盾的要求時，判定結果取決於資料列的讀取順序
  ——那是一個沒有訊號的錯誤。前綴同時服務「取某組全部要求」這個最主要的讀法，故不另建索引。

**設計說明**:
- **`comparator` 的合法值域於寫入端驗證而非以 CHECK 表達**：合法組合取決於該鍵的定義（在程式碼
  裡），資料庫看不到那份定義，寫成 CHECK 只擋得住四值以外的字面量，擋不住「對開關型鍵用 min」
  這種真正會判錯的組合。
- **開關與選項一律 `equals`**：這兩類的取值之間沒有強弱序（某個開關的開與關哪個比較嚴，取決於
  條文要求哪一個），以序位比較會讓要求值被靜默解讀成「至少這麼嚴」而判錯。
- **`review` 不是漏填**：條文寫的是語境式要求時，沒有一個數字或開關值代表得了它。系統不替條文
  發明一個值（那會讓閱讀者以為那個門檻有出處），改為連同目前值列出，由稽核人員判讀。
- **`reference_only` 與 `review` 是不同的東西**：前者有值但值沒有規範出處（待機構確認），
  後者根本沒有值（待稽核判讀）。兩者都不計入符合或偏離，摘要各自成格。

---

### 57. PolicyClauseAnnotation（機構備註與人工確認）

**表名**: `policy_clause_annotations`
**檔案**: `backend/internal/model/policy_group.go`
**建表方式**: **增量 `20260909_policy_groups`（非 baseline）**，複合主鍵 `(group_code, clause_no)`；
除主鍵外不另建索引、無 CHECK、**無 FK**

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `GroupCode` | string | `primaryKey;size:64` | `group_code` | 所屬政策組；複合主鍵之一 |
| `ClauseNo` | string | `primaryKey;size:64` | `clause_no` | 所屬條文的條號；複合主鍵之一 |
| `Note` | string | `type:text;not null;default:''` | `note` | 機構備註（純文字，不影響判定） |
| `ConfirmedBy` | string | `size:100;not null;default:''` | `confirmed_by` | 最近一次人工確認的操作者；空字串＝尚未確認 |
| `ConfirmedAt` | *time.Time | - | `confirmed_at` | 最近一次人工確認的時刻；未確認時為 NULL |
| `ConfirmationNote` | string | `type:text;not null;default:''` | `confirmation_note` | 確認時附的一句說明 |
| `CreatedAt` / `UpdatedAt` | time.Time | - | `created_at` / `updated_at` | 時間戳 |

**設計說明**:
- **刻意不設外鍵到條文列**：條文列會因產品升級而被標記移除，備註必須在那之後仍然存在且可讀。
  外鍵會把兩者的生命週期綁在一起，而它們本來就不同。同理，**刪除單條自建條文不刪它的備註**；
  只有刪除整個自建組才連帶清除。
- **確認不設到期**：由機構決定何時重新確認，**再次確認覆蓋前次**，歷史留在操作日誌裡。
- 備註與確認都是機構寫入的資料，**不影響判定結果**；人工確認只作用於待確認（參考值）的條文，
  作用是讓該筆判定的 `confirmed_by`／`confirmed_at` 有值。

---

### 58. KEKTopology（委託模式的保管處拓撲）

**表名**: `kek_topologies`
**檔案**: `backend/internal/model/kek_topology.go`
**建表方式**: **增量 `20260913_kek_topology`（非 baseline）**，單列表：
`CONSTRAINT kek_topologies_singleton_check CHECK ((singleton = 1))` ＋
`CREATE UNIQUE INDEX idx_kek_topologies_singleton ON kek_topologies (singleton)`

| 欄位 | 類型 | GORM Tags | JSON | 說明 |
|------|------|-----------|------|------|
| `ID` | uint | `primarykey` | `id` | 主鍵 |
| `Singleton` | uint8 | `not null;default:1;uniqueIndex` | - | 單列守衛欄；恆為 1 |
| `Provider` | string | `size:16;not null;default:''` | `provider` | 服務商（aws／gcp／vault）。**非事實源**：實際生效的服務商由部署檔的 `KEK_KMS_PROVIDER` 宣告，本欄只記這一列是為哪一家設定的 |
| `Address` | string | `size:255;not null;default:''` | `address` | 保管處位址（Vault 專屬，須 `https://`） |
| `TransitKeyName` | string | `size:128;not null;default:''` | `transit_key_name` | Transit 具名金鑰（Vault 專屬） |
| `RoleID` | string | `size:128;not null;default:''` | `role_id` | AppRole 的角色識別（Vault 專屬；**非秘密**，秘密是角色密鑰） |
| `Region` | string | `size:64;not null;default:''` | `region` | 服務區域（AWS 專屬；GCP 不使用，Vault 不要求） |
| `UpdatedBy` | string | `size:100;not null;default:''` | `updated_by` | 最後變更者（課責；變更前後值另入稽核） |
| `CreatedAt` / `UpdatedAt` | time.Time | - | `created_at` / `updated_at` | 時間戳 |

**設計說明**:
- **為什麼是單列專用表而不是 `security_policies` 的 key-value**：(1) 原子性——一次拓撲更新是三到四個
  欄位，key-value 形態下中途失敗會留下「位址已改、角色未改」的半套目的地；(2) `security_policies`
  是合規政策面，拓撲不是合規旋鈕、沒有建議值、也不該進偏離摘要；(3) 它是具型別的設定
  （位址須 HTTPS、識別有字元與長度約束），同型前例是 `ldap_directories` 與 `syslog_settings`。
- **全部欄位明文，且不得改為信封加密欄**：本表的讀取時點在**已封存狀態**（解封頁載入、建構 provider），
  此時資料金鑰尚未解出。拓撲是非秘密，明文儲存不降低保護等級；改為加密會讓解封頁在封存狀態白屏，
  而那正是最需要它的時點。
- **秘密不在本表**：AWS 存取金鑰、GCP 服務帳號金鑰檔內容、Vault 角色密鑰或權杖一律不落任何持久化
  位置，只存在於該解封世代的記憶體憑證持有者，封存即抹除。
- **金鑰識別不在本表**（Vault 的 Transit 金鑰名除外）：既有部署沿 `data_keys.kek_id`，本表不另存一份
  可與之分歧的副本——分歧時解封頁顯示的金鑰與實際解包用的金鑰不同，核對就失去意義。
- **兩道單列守衛缺一不可**：單靠 unique index 只禁止相同值重複（`singleton=1` 與 `singleton=2` 仍可
  並存），單靠 CHECK 則擋不住兩列都是 1。兩列並存時「主金鑰送去哪裡解」取決於讀取順序。

---


### 59. agent_visibility_exposures（agent 識別字告知事實）

| 欄位 | 型別 | 約束／語義 |
|---|---|---|
| user_id | bigint | NOT NULL，與 asset_id 組成主鍵；只記 agent |
| asset_id | bigint | NOT NULL，已告知的資產識別字 |
| first_seen_at | timestamptz | NOT NULL，首次告知時間 |
| last_seen_at | timestamptz | NOT NULL，最近告知時間 |

由 `20260921_agent_visibility_exposures` 增量建立，清單實際當頁與任務項核准交易逐筆 upsert。無級聯刪除，目標刪除後仍保留告知證據；不回填升級前紀錄。此表不是歷史權限快照。Down 拒絕破壞證據，回滾僅停用讀寫。

### 60. agent_tool_calls（工具呼叫帳本）

由 `20260921_agent_audit_ledger` 增量建立。所有未註明 nullable 的欄位 NOT NULL。

| 欄位 | PostgreSQL 型別／約束 |
|---|---|
| id | bigserial PK |
| seq | bigint > 0；與 user_id 唯一 |
| user_id、agent_token_id、owner_user_id | bigint，分別 REFERENCES users／agent_tokens／users |
| access_request_id、session_id、on_behalf_of_user_id | nullable bigint FK access_requests／sessions／users |
| tool | varchar(64) |
| args_redacted | jsonb，參數（原文；`session_handle` 為 `fp:` 指紋、命中機敏規則的片段為固定標記）——`20260924_agent_tool_call_args_retained` 前寫入的列為整欄遮罩 |
| args_sealed | bytea nullable，命中機敏規則時的參數原文信封密文（AAD 綁 `agent_tool_calls|args_sealed`，走 KEK／DEK 輪替登記；不進列級 HMAC，只經 `GET /agent-tool-calls/:id/arguments` 帶理由解密） |
| args_retained | boolean NOT NULL DEFAULT false，`20260924_agent_tool_call_args_retained` 起寫入的列為 true；false 表示參數當時被整欄遮罩、原文不存在。**true 時進列級 HMAC 載荷**（附加 `\|retained=1`，false 列載荷逐位元不變），把 true 改 false 會驗章失敗 |
| decision | varchar(16)，pending／allowed／denied／breaker／rate_limited |
| denial_code、result_status | varchar(100)、varchar(32) |
| result_digest、integrity_hmac | varchar(64)，SHA-256／列級 HMAC |
| result_excerpt | text，octet_length <= 2048 |
| masked_count、duration_ms | bigint >= 0 |
| created_at | timestamptz，送出時刻 |
| key_version | bigint，簽署鑰版本 |

只有 list_assets／request_access／check_request 可無任務 id（DB CHECK）。索引為 `(user_id,seq)` UNIQUE、access_request_id 與 created_at。先寫 pending，再以同 id 完成結果，不補寫崩潰列、不刪除。第一階段固定欄位不可改，完成以舊 HMAC＋pending CAS；結果完整內容由列級 HMAC 保護。最新檢查點為 v3，第一階段聚合入鏈，結果不入鏈；舊章不重簽、不降版。

### 61. agent_task_reports（不可變任務報告版本）

| 欄位 | 型別／約束 |
|---|---|
| id | bigserial PK |
| access_request_id | bigint NOT NULL FK access_requests |
| user_id | bigint NOT NULL FK users；原 agent 提交者 |
| version | bigint NOT NULL > 0；與 access_request_id 唯一 |
| body | text NOT NULL |
| submitted_at | timestamptz NOT NULL |

每版新增、ORM 拒絕更新／刪除；提交交易記版本與正文摘要入 audit_logs。修訂窗由 access_requests.closed_at 起算 24 小時；missing_report_at_close 依該時刻前是否已有版本判定，補交不改此事實。

### 62. agent_probe_events（範圍外識別字引用）

| 欄位 | 型別／約束 |
|---|---|
| id | bigserial PK |
| user_id、agent_token_id | bigint NOT NULL FK users／agent_tokens |
| asset_ref | bigint NOT NULL；非 FK，可記不存在的目標 |
| endpoint | varchar(255) NOT NULL |
| class | varchar(16) NOT NULL CHECK never_visible／revoked／retired |
| created_at | timestamptz NOT NULL |

索引 `(user_id,class,created_at)`。主體列鎖下 COUNT DISTINCT asset_ref，只計時間窗內 never_visible；不使用行程記憶體計數。分類證據見 agent_visibility_exposures。

### Agent 稽核鏈與控制的既有表增量欄位與回退

- sessions：nullable actor_kind varchar(16) CHECK human／agent；on_behalf_of_user_id 與 owner_user_id 為 nullable bigint REFERENCES users；revoked_during_session_at 為 nullable timestamptz。前置的 agent_token_id／access_request_id 不重建。人類舊列保留 NULL。
- audit_checkpoints：nullable tool_call_id_from、tool_call_id_to、tool_call_row_count bigint 與 tool_call_agg_hash varchar(64)，v3 載荷在 v2 欄序末尾加這四欄；v1／v2 仍照原版驗證。
- command_alerts：kind 擴至 varchar(32)，CHECK 加 agent_breaker_tripped；session_id nullable，但 CHECK 只允許此種熔斷告警無會話（其後 `20261018_system_security_alerts` 另放行 `system_security`）。既有規則／降級／新來源告警仍需 session_id。
- 增量依序為 agent_audit_ledger、agent_breaker_alert、agent_visibility_exposures、agent_subject_rules。Down 不刪歸責證據。舊版不理解新規則主體、可空告警或 v3 載荷，回退須先保全升級後證據，再使用升級前一致備份；不得在現行 DB 刪欄或重簽鏈。

### 63. user_group_roles（使用者群組 × 角色指派）

**表名**: `user_group_roles`；**檔案**: `backend/internal/model/authz_state.go`（`model.UserGroupRole`）；歸授權模組（authz）所有，其他模組只經 authz 的對外函式寫入。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `user_group_id` | bigint NOT NULL | 使用者群組；複合主鍵之一 |
| `role_id` | bigint NOT NULL | 角色；複合主鍵之一 |
| `scope_kind` | varchar(8) NOT NULL DEFAULT `'global'` | `global`／`nodes`，CHECK `user_group_roles_scope_kind_check` |
| `created_at` | timestamptz NOT NULL | 建立時間 |
| `created_by` | bigint NULL | 建立者 |

由 `20261016_authz_permission_model` 建立。未宣告外鍵，群組或角色刪除不會級聯清除本表的列。升級後本表為空；寫入口為 `PUT /api/v1/user-groups/:id/role-bindings`（整組替換群組的角色指派），與群組成員異動、群組刪除一樣在同一交易推進權限版本（見第 65 節）。

### 64. role_binding_nodes（節點範圍指派所涵蓋的節點）

**表名**: `role_binding_nodes`；**檔案**: 同上（`model.RoleBindingNode`）。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `subject_kind` | varchar(16) NOT NULL | `user`／`user_group`，CHECK `role_binding_nodes_subject_kind_check`；複合主鍵之一 |
| `subject_id` | bigint NOT NULL | 使用者或使用者群組的 id；複合主鍵之一 |
| `role_id` | bigint NOT NULL | 角色；複合主鍵之一 |
| `node_id` | bigint NOT NULL | 資產節點；複合主鍵之一（各含子樹） |

由 `20261016_authz_permission_model` 建立。未宣告外鍵。升級後本表為空；`scope_kind` 為 `nodes` 的指派才會在此有列。

### 65. authz_state（權限狀態，單列）

**表名**: `authz_state`；**檔案**: 同上（`model.AuthzState`）。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | integer NOT NULL DEFAULT 1 | 主鍵；CHECK `authz_state_single_row_check`（`id = 1`）保證只有一列 |
| `version` | bigint NOT NULL DEFAULT 0 | 權限版本。下列寫入與該寫入同一交易、於寫入之後加一：角色指派（直接指派、使用者群組的角色指派替換、外部群組映射的賦予與撤銷、釘住、建立帳號時帶預設角色，含外部登入首次建立帳號）、使用者群組的成員異動（含登入時依映射重算）與群組刪除、外部群組映射規則的建立、修改與刪除（含身分來源刪除時一併刪除其規則）、帳號的啟用、停用與刪除（含解綁外部身分並停用）、agent 擁有者變更；資產拓撲的寫入：建立資產並掛載節點（單筆與批次匯入）、資產的節點掛載集合實際改變、刪除仍有掛載的資產、節點搬移、節點刪除（連同同一交易內對指向該節點之授權的級聯撤銷），每筆寫入交易至多推進一次。只改節點名稱或描述、掛載集合不變的資產更新、建立不掛載節點的資產、節點建立（新節點下尚無資產）不推進；資產授權規則的寫入，本版不推進。共用憑證的歸屬寫入（建立共用憑證、專用與共用之間的範圍轉換、變更擁有節點、單筆與批次改歸）於同一交易推進，每交易一次；批次改歸沒有任何一筆實際改變時不推進。唯讀呼叫與不改變狀態的呼叫不推進 |
| `model_migrated_at` | timestamptz NULL | 權限模型遷移寫入報告的時間 |
| `model_migration_report` | text NULL | 權限模型遷移報告（JSON）：各內建角色的指派計數（全部、映射來源、兩者並存）、本地管理員數、未知角色名與其指派數、懸空指派數、本次補建的內建角色。不含時間與環境資訊，同一份輸入資料得同一份文字；已有報告則不覆寫 |
| `restore_generation` | varchar(64) NOT NULL DEFAULT `''` | 還原世代：256-bit 隨機值（hex）。空字串＝從未還原過（legacy 世代），升級與一般重啟不改它。只在還原交易內換新，與 `version + 1` 同一交易；重啟與重跑遷移保持已提交值。登入簽章金鑰由 `JWT_SECRET` 與本欄派生（空世代即 `JWT_SECRET` 本身），讀不到本欄時一律拒絕驗證而不退回原鑰 |
| `restore_op_id` | varchar(64) NOT NULL DEFAULT `''` | 最近一次還原交易的操作識別（管理腳本的還原時間戳） |
| `restore_input_digest` | varchar(64) NOT NULL DEFAULT `''` | 最近一次還原匯入的 dump 的 SHA-256。同一個（操作識別、輸入摘要）已提交過即視為同一次還原的接續，不再換世代；不同即為另一次匯入 |
| `restore_status` | varchar(16) NOT NULL DEFAULT `''` | `pending`（還原交易已提交，後端尚未完成放行）／`seal_pending`（後端啟動時已記下 `restore` 事件〔附證已啟用時同交易〕，涵蓋新世代的檢查點尚未封出；重啟後仍在，啟動時補封）／`done`（涵蓋新世代的檢查點已封出）／空字串（從未還原） |
| `restored_at` | timestamptz NULL | 還原交易提交的時間 |

由 `20261016_authz_permission_model` 建立；遷移同一交易內寫入初始列（`version = 0`）。`restore_*` 五欄由增量 `20261017_permission_state_attestation` 加欄，存量列為空值。授權判定不讀 `version`；讀者是權限狀態快照（備份的 `snapshot.txt` 摘要與檢查點附證）與還原世代的讀取（登入簽章金鑰、refresh／agent 憑證的世代比對）。表所有權歸授權模組（authz）。

### 66. permission_state_events（權限狀態事件鏈）

**表名**: `permission_state_events`；**檔案**: `backend/internal/model/permission_state_event.go`（`model.PermissionStateEvent`）。**表所有權歸稽核模組（audit）**；其他模組經 `authz.BeginPermissionChange`／`AdvanceVersion`／`SettlePermissionChange` 與 audit 的對外函式寫入，不直接寫表。只追加，不刪除；唯一的更新是下文的段 2 前補章。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial PRIMARY KEY | 主鍵 |
| `seq` | bigint NOT NULL，唯一索引 `uq_permission_state_events_seq` | 鏈序號，連續 |
| `version` | bigint NOT NULL | 寫入當下的 `authz_state.version` |
| `kind` | varchar(16) NOT NULL，CHECK `permission_state_events_kind_check` | `activate`（附證啟用的基準；與它的第一個帶附證檢查點在同一封章交易內提交，該啟用是否為可信起點由那個檢查點簽章內的起點旗標決定）／`change`（一次權限變更，與資料寫入同一交易）／`restore`（還原後由後端記下）／`untraced`（偵測到兩次合法事件之間有繞過應用程式的直接改庫，差集獨立成一筆）／`accept`（超級管理員確認不符並以目前狀態為新基準；對帳無法判定時為重設比對基準，`delta` 帶 `rebase: true`；見 API_SPEC「稽核失效事件」） |
| `op_id` | varchar(64) NOT NULL | 操作識別 |
| `prev_digest` | varchar(64) NOT NULL | 前一事件的 digest（雜湊鏈） |
| `before_digest`／`after_digest` | varchar(64) NOT NULL | 事件前後權限狀態快照的 digest |
| `delta` | text NOT NULL | 元素層級差集（具型別識別），重放的輸入 |
| `after_body` | text NOT NULL | 事件後的完整 canonical 快照，供寫下一筆事件時計算差集 |
| `digest` | varchar(64) NOT NULL | 本事件的 digest |
| `activated_seq` | bigint NULL | 僅 `activate` 事件：同交易封出的檢查點序號（僅供人讀；不是起點判定的輸入） |
| `created_at` | timestamptz NOT NULL | 寫入時間 |
| `integrity_hmac` | varchar(64) NOT NULL DEFAULT `''` | 逐列完整性驗證碼（HMAC-SHA256 hex，固定域 `permission_state_event_v1`），涵蓋由欄位重算的 digest、列上的 digest、`after_body` 的雜湊、`activated_seq` 與鑰版本；與 `audit_logs.integrity_hmac` 用同一組完整性密鑰。空字串＝未蓋章（升級前的舊列，或寫入當下取不到密鑰），對帳時視為不可信。由增量 `20261017_permission_state_event_integrity` 加欄 |
| `key_version` | bigint NOT NULL DEFAULT 0 | 蓋章鑰版本（與 `audit_logs.key_version` 同一條版本鏈）。同上加欄 |

由 `20261017_permission_state_attestation` 建立，升級後為空；第一次封章時在同一個封章交易內寫入 `activate` 事件後才開始累積（封章失敗則一併回滾）。事件寫入失敗時，同交易的權限變更與版本推進一併回滾。完整性分兩層：雜湊鏈加上檢查點附證（`audit_checkpoints.perm_*`）錨定序列與鏈頭；逐列的 `integrity_hmac` 證明該列由持有完整性密鑰的應用程式寫入。重放時驗證碼不符或缺失的列一律計為無來源變動（`accept` 列亦同，不清掉先前的無來源變動；帶重設標記的 `accept` 只在驗證碼有效時作為重放起點）。完整性密鑰取不到時照常寫入、不擋操作，該列在對帳時告警；後端段 2 之前（還原完成時）寫下的列，由同一行程在完整性服務建立時補章，這是本表唯一的更新。鏈尾在下一次封章之後才受附證簽章錨定，與 `audit_logs` 尾端相同。快照與事件不含名稱、電子郵件或秘密，外部群組比對字串只存不可逆指紋。

### 67. role_permissions（自訂角色的權限鍵集合）

**表名**: `role_permissions`；**檔案**: `backend/internal/model/authz_state.go`（`model.RolePermission`）。所有者模組為 identity。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `role_id` | bigint NOT NULL | 角色 ID；外鍵 `fk_role_permissions_role` 指向 `roles` |
| `permission_key` | varchar(64) NOT NULL | 權限目錄中的明列鍵；與 `role_id` 組成複合主鍵。只存明列鍵，不存「管理整組」之類的萬用值，也不存呈現專用的 `ui:` 鍵 |

由 `20261017_role_definitions` 建立。升級後本表為空；內建與鎖定範本的集合在程式中，不在本表。自訂角色由內部角色定義服務在同一交易內寫入本表、推進定義版本與權限版本並留下審計；對外寫入口為角色管理頁面與 `/api/v1/role-definitions` 的新增、複製、修改、刪除四條寫入路由，僅超級管理者可在服務層通過；既有 `GET /roles` 維持升級前的相容角色目錄；各指派入口另接受範本與自訂角色，照常經過保護角色與指派能力等規則（自訂角色不能直接作外部群組映射的目標）。刪除自訂角色採軟刪並改名釋出名稱，本表的列保留作歷史。整張表隨資料庫備份一併保存。權限狀態快照格式 2 的 `role_perms`（角色與權限鍵）與 `role_defs`（角色 ID、定義版本、範本來源；不含名稱與說明）兩個集合涵蓋本表與 `roles` 的定義欄，因此自訂角色的內容進封章附證、事件鏈差集、備份摘要的 `authz.digest`，以及還原前的參照核對（未知權限鍵、懸空角色或範本來源、負數定義版本、內建或存量角色上的權限列一律拒絕）；格式 1 的舊快照與封章仍可解碼與驗章。

### 68. system_alert_details（系統安全告警明細）

**表名**: `system_alert_details`；**檔案**: `backend/internal/model/system_alert.go`（`model.SystemAlertDetail`）。表所有權歸稽核模組（audit）。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `alert_id` | bigint NOT NULL，主鍵 | 即 `command_alerts.id`（`kind = 'system_security'` 的那一列）；外鍵 `fk_system_alert_details_alert`，`ON DELETE CASCADE`：告警被保留政策清除時明細一併刪除 |
| `alert_type` | varchar(64) NOT NULL，索引 `idx_system_alert_details_type` | 告警類型鍵（登錄於系統告警目錄）；與告警列的 `rule_name`、`reason_code` 同值 |
| `target_kind` | varchar(32) NOT NULL | 告警對象的種類 |
| `target_id` | varchar(128) NOT NULL DEFAULT `''` | 告警對象的識別 |
| `params` | text NOT NULL DEFAULT `'{}'` | 參數（JSON）：只能使用該類型在目錄中宣告的鍵，不含秘密，網址只存遮罩後的值；不塞進告警列的 `command` 欄 |
| `correlation_id` | varchar(64) NOT NULL DEFAULT `''` | 關聯識別：與產生端同交易稽核列 `details` 內的同名欄同值，供從告警回查操作日誌 |
| `skipped_channels` | text NULL | 產生時因門檻未推送的啟用通道 JSON 陣列，每項含 `channel_id`、`name`、`min_severity`。NULL 表示舊版未記錄，`[]` 表示無略過。由 `20261221_system_alert_skipped_channels` 新增 |
| `published_at` | timestamptz NULL，部分索引 `idx_system_alert_details_unpublished`（`published_at IS NULL`） | 離機轉發（syslog）完成時刻；NULL＝尚未轉發，投遞程序每輪先補轉發 |
| `created_at` | timestamptz NOT NULL | 事件發生時間 |

由 `20261018_system_security_alerts` 建立，升級後為空。告警列、明細與各目的地的投遞列在同一交易內寫入。系統安全告警先以有效分級篩選啟用通道，再解開目的地，合併通道變更前後可讀的快照並去重。已由快照排入的本通道不列為略過。
分級實際改變時，覆寫、稽核與一則 `system_alert_severity_changed` 告警同交易寫入，任一步失敗即回滾。此類型免篩，所有啟用中的通道均納入，停用的通道不納入。相同目的地仍去重，告警與投遞列保存當時的有效分級，`skipped_channels` 為空陣列。門檻或分級變動不回溯，重送不再判斷。

### 69. system_alert_outbox（通知的待投遞紀錄）

**表名**: `system_alert_outbox`；**檔案**: `backend/internal/model/notification_delivery.go`（`model.NotificationDelivery`）。表所有權歸稽核模組（audit）。
由 `20261018_system_security_alerts` 建立；`delivery_key` 由 `20261024_system_alert_delivery_key` 補上；`20261120_notification_delivery_layer` 起成為所有通知類別共用的待投遞紀錄（表名沿用），`last_failed_at`、`ended_at` 由 `20261121_notification_delivery_last_failed`、`20261121_notification_delivery_ended_at` 補上。

每個目的地一列，分兩種：
- **帶快照**（`category = 'system_security_alert'`）：指向告警列（`alert_id`），目的地欄位（類型、名稱、語言、網址、秘密、目標、版本）是告警產生當下的快照，之後通道改設定、停用或刪除都照快照送出。由約束 `system_alert_outbox_snapshot_ref` 保證。
- **不帶快照**（`command_alert`、`system_event`）：指向通知內容（`message_id`，見第 82 節），目的地欄位一律為空字串、`dest_version` 為 0，送出時以 `source_channel_id` 讀通道當下的設定；通道停用或刪除時標為 `canceled`。由約束 `system_alert_outbox_live_ref` 保證。
- **個人訊息**（`audience = 'user'`，`20261121_targeted_notification` 起）：不帶快照的系統事件紀錄的一種，送往開啟對個人派送的通道、以私訊送給 `recipient_user_id` 那位使用者；同一則內容對同一人至多一筆。通道列表的送達狀況只統計 `audience = 'channel'` 的紀錄。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial PRIMARY KEY | 主鍵（只供內部；送給收端的投遞識別是 `delivery_key`） |
| `category` | varchar(32) NOT NULL DEFAULT `'system_security_alert'`，CHECK `system_alert_outbox_category_check`（`system_security_alert`／`command_alert`／`system_event`） | 通知類別；升級前的既有列由預設值取得 `system_security_alert` |
| `alert_id` | bigint NULL，索引 `idx_system_alert_outbox_alert` | 所屬告警（帶快照者必填）；外鍵 `fk_system_alert_outbox_alert`，`ON DELETE CASCADE`。`20261120_notification_delivery_layer` 去掉 NOT NULL |
| `message_id` | bigint NULL，索引 `idx_system_alert_outbox_message` | 所屬通知內容（不帶快照者必填）；外鍵 `fk_system_alert_outbox_message` → `notification_messages(id)`，`ON DELETE CASCADE` |
| `severity` | varchar(10) NOT NULL DEFAULT `'low'`，CHECK `system_alert_outbox_severity_check`（`high`／`medium`／`low`） | 處理先後；既有列於 migration 內以所屬告警的分級回填 |
| `dest_type` | varchar(20) NOT NULL，CHECK `system_alert_outbox_dest_type_check`（`webhook`／`slack`／`slack_app`／空字串） | 目的地類型快照；不帶快照者為空字串 |
| `dest_name` | varchar(100) NOT NULL DEFAULT `''` | 目的地名稱快照 |
| `dest_language` | varchar(8) NOT NULL，CHECK `system_alert_outbox_language_check`（`zh-TW`／`en-US`／`ja-JP`／空字串） | 送出內容的語言快照；不帶快照者為空字串 |
| `dest_target` | varchar(64) NOT NULL DEFAULT `''` | 目標快照（`slack_app` 的頻道識別碼）；個人訊息紀錄在解析後寫入收件人的 Slack 使用者識別碼 |
| `dest_version` | integer NOT NULL DEFAULT 0 | 產生當下通道的 `destination_version`；不帶快照者恆為 0。投遞程序以（`source_channel_id`, `dest_version`）分組輪流取件 |
| `audience` | varchar(16) NOT NULL DEFAULT `'channel'`，CHECK `system_alert_outbox_audience_check`（`channel`／`user`） | 收件對象：送到通道設定的頻道，或以私訊送給個人（`20261121_targeted_notification`）；升級前的列為 `channel` |
| `recipient_user_id` | bigint NULL（不設外鍵），部分唯一索引 `idx_system_alert_outbox_message_recipient`（`message_id, recipient_user_id`，`audience = 'user'`） | 個人訊息的收件人；CHECK `system_alert_outbox_recipient_ref`：`audience = 'user'` 時必填且類別必為 `system_event`，`audience = 'channel'` 時必為空。使用者被刪除時保留識別碼，送出前查不到即以 `recipient_ineligible` 取消 |
| `source_channel_id` | bigint NULL，索引 `idx_system_alert_outbox_source_created`（`source_channel_id, created_at`） | 來源通知通道（不帶快照者必填）；沒有外鍵，通道刪除後仍保留 |
| `url_enc` | text NOT NULL | 目的地網址快照，信封加密（登記於 `envelopeMigrationTargets`）；不帶快照者為空字串 |
| `secret_enc` | text NOT NULL DEFAULT `''` | 簽章密鑰或 `slack_app` token 的快照，信封加密（同上）；不帶快照者為空字串 |
| `state` | varchar(16) NOT NULL DEFAULT `'pending'`，CHECK `system_alert_outbox_state_check` | `pending`／`retrying`／`delivered`／`abandoned`／`canceled` |
| `attempts` | integer NOT NULL DEFAULT 0 | 已嘗試次數；認領送出時先加 1，上限 48 |
| `next_attempt_at` | timestamptz NOT NULL，部分索引 `idx_system_alert_outbox_due`（`source_channel_id, dest_version, audience, next_attempt_at`，`state IN ('pending','retrying')`） | 下次可投遞時刻（退避 1 秒起倍增、上限 2 小時） |
| `lease_until` | timestamptz NULL | 認領租約到期時刻 |
| `last_error` | text NOT NULL DEFAULT `''` | 最後一次失敗的原因（已抹除網址與 token、截斷） |
| `last_failed_at` | timestamptz NULL | 最後一次登記失敗的時刻；送達時不清除。升級前的列為空 |
| `throttled_since` | timestamptz NULL | 第一次因限流被延後的時刻，之後不清除；自此 72 小時仍在進行中即以 `rate_limited` 放棄 |
| `end_reason` | varchar(32) NOT NULL DEFAULT `''`，CHECK `system_alert_outbox_end_reason_check` | 放棄或取消的原因：`max_attempts`／`snapshot_unreadable`／`type_unregistered`／`render_failed`／`channel_disabled`／`channel_deleted`／`precheck_canceled`／`rate_limited`，個人訊息另有 `request_resolved`／`recipient_ineligible`／`direct_message_disabled`／`no_email`／`email_ambiguous`／`recipient_not_found`；未結束為空字串 |
| `ended_at` | timestamptz NULL | 轉為放棄或已取消的時刻；升級前已是終態的列為空 |
| `delivered_at` | timestamptz NULL | 投遞成功時刻 |
| `created_at` | timestamptz NOT NULL | 建立時間 |
| `delivery_key` | varchar(32) NOT NULL DEFAULT `''`，唯一索引 `idx_system_alert_outbox_delivery_key` | 送給收端的投遞識別（payload 的 `delivery_id`）：建立當下隨機產生的 32 個十六進位字元，同一列重送不變；還原備份後新建的列必為新值，不會與還原前發出的識別重複。增量 `20261024_system_alert_delivery_key` |

投遞語義為至少一次：每列最多嘗試 48 次，重啟後依本表狀態接續；到達上限、限流延後超過 72 小時、型別不在登錄中、快照解不開或內容無法渲染時標為 `abandoned`。啟用且符合門檻或免篩，但網址或密鑰密文解不開的通道，在產生系統安全告警時也會得到一列：建立時即為 `abandoned`、`attempts` 為 0、`end_reason` 為 `snapshot_unreadable`、`last_error` 記原因、`url_enc` 與 `secret_enc` 留空，讓明細看得到該目的地沒送，而產生告警的業務操作不受影響。系統安全告警的列隨告警記錄保存；不帶快照的列與其通知內容一起由保留清理刪除（第 82 節）。

### 70. system_alert_severity_overrides（系統安全告警分級覆寫）

**表名**: `system_alert_severity_overrides`；**檔案**: 同上（`model.SystemAlertSeverityOverride`）。表所有權歸稽核模組（audit）。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `alert_type` | varchar(64) NOT NULL，主鍵 | 告警類型鍵 |
| `severity` | varchar(10) NOT NULL，CHECK `system_alert_severity_overrides_severity_check`（`high`／`medium`／`low`） | 覆寫後的分級 |
| `updated_by` | bigint NOT NULL | 最後修改者 |
| `updated_at` | timestamptz NOT NULL | 最後修改時間 |

由 `20261018_system_security_alerts` 建立，升級後為空；沒有列的類型使用目錄登錄的預設分級。實際變更時同交易寫入稽核與分級調整告警，前後有效分級相同時不產生告警。

### 71. user_channel_observations（逐通道最近已知群組觀測）

**表名**: `user_channel_observations`；**檔案**: `backend/internal/model/identity_group_mapping.go`（`model.UserChannelObservation`）。所有者模組為 identity。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `user_id` | bigint NOT NULL | 帳號；外鍵 `fk_user_channel_observations_user` 指向 `users`；複合主鍵之一 |
| `channel` | varchar(64) NOT NULL | 登入通道（外部身分來源）；複合主鍵之一 |
| `last_known_at` | timestamptz NOT NULL | 該通道最近一次確實讀到群組的時間 |

由 `20261020_mapping_observation_times` 建立，並回填：凡持有角色或使用者群組映射支持的（帳號，通道）得一列，時間取 `users` 既有群組快照與升級當下較晚者；快照通道照舊得一列快照時間。只供有界重新驗證：登入時該通道讀不到群組，且最近已知觀測超過政策 `mapping_revalidation_hours`（0＝不設限）或沒有列，即收回該通道的全部映射支持；未知觀測不更新本列。本表不參與授權判定，授權一律走映射事實與支持表。

### 72. security_policy_floor_raises（保留下限抬升紀錄）

**表名**: `security_policy_floor_raises`；**檔案**: `backend/internal/model/security_policy.go`（`model.SecurityPolicyFloorRaise`）。表所有權歸 policy 模組（由 `retention_floor.go` 的啟動對帳寫入，審計模組不寫此表）。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial，主鍵 `security_policy_floor_raises_pkey` | 主鍵 |
| `policy_key` | varchar(64) NOT NULL | 被抬升的政策鍵（四個資料保留鍵之一，或跟隨抬升的檢查點保留鍵） |
| `old_value` | text NOT NULL | 抬升前的值 |
| `new_value` | text NOT NULL | 抬升後的值 |
| `reason` | varchar(32) NOT NULL | 理由碼：`below_floor`（資料保留值低於下限）、`cross_key_follow`（檢查點保留為保住原本成立的涵蓋關係而跟隨抬升）。無 CHECK，值域由程式常數限定 |
| `raised_at` | timestamptz NOT NULL | 抬升時刻 |
| `product_version` | varchar(64) NOT NULL | 執行抬升的產品版本 |

由 `20261026_security_policy_floor_raises` 建立，升級後為空；沒有索引、沒有外鍵、不回填。啟動時的冪等對帳把存量 1 至 6 天的資料保留值抬升到下限（7 天），每改一個鍵記一列，與政策值的更新在同一交易；對帳可重入，已達下限的鍵不再產生列。審計日誌會被保留政策清除，管理者可能在升級多日後才首次登入，所以抬升紀錄另存於本表，不受審計保留清除，可事後查到哪些保留鍵在升級時被抬升、由什麼值抬到什麼值；本表由啟動時的對帳寫入；`GET /api/v1/dashboard/retention-adjustments` 唯讀取用它（見 API_SPEC 的儀表板 API 一節），儀表板的新版說明卡以此列出升級時被抬升的保留項目，也可直接查表。本表不參與授權判定與保留判定。

### 73. user_release_guidance（使用者版本說明關閉狀態）

**表名**: `user_release_guidance`；**檔案**: `backend/internal/model/user_release_guidance.go`（`model.UserReleaseGuidance`）。表所有權歸 identity 模組（只由 `ReleaseGuidanceService` 讀寫，見 `backend/internal/modules/identity/release_guidance.go`）。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `user_id` | bigint NOT NULL，複合主鍵之一；外鍵 `fk_user_release_guidance_user` 指向 `users(id)`，`ON DELETE CASCADE` | 關閉說明的使用者，一律取自認證結果 |
| `notice_version` | varchar(32) NOT NULL，複合主鍵之一 | 說明版本；目前只有 `1.18.0`，與產品修補版號分開 |
| `dismissed_at` | timestamptz NOT NULL | 首次關閉的時刻 |

主鍵為 `user_release_guidance_pkey` ＝ `(user_id, notice_version)`，沒有其他索引。

由 `20261028_user_release_guidance` 建立，升級後為空，不回填：缺列即尚未關閉，所以升級後每位使用者第一次登入都會看到說明卡。關閉是冪等寫入（鍵衝突時什麼都不改），`dismissed_at` 因此保留首次關閉的時刻；只有真的新增了一列，才在同一交易內寫一列 `update`／`user` 審計。本表只存個人偏好，不存說明全文，也不存任何帳號、資產或憑證資訊；不參與授權判定，不加入權限事件與附證投影；屬完整資料庫備份的範圍，還原備份後關閉狀態回到備份當時的樣子。帳號列被實際刪除時，該使用者的列隨之刪除。對外介面見 API_SPEC 的版本說明關閉狀態一節。

### 74. credential_host_identity_confirmations（憑證工作的主機身分人工承接紀錄）

**表名**: `credential_host_identity_confirmations`；**檔案**: `backend/internal/model/host_key.go`（`model.CredentialHostIdentityConfirmation`）。逐工作、只驗證的人工承接紀錄；不改寫工作列上原有的綁定快照。**無外鍵、不 cascade**：一般候選轉正後會被刪除，承接證據必須留下。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial，主鍵 `credential_host_identity_confirmations_pkey` | 主鍵 |
| `kind` | varchar(16) NOT NULL | 工作種類：`candidate`（一般候選）或 `member`（輪替成員） |
| `job_id` | bigint NOT NULL | 工作列 ID（無外鍵） |
| `revision` | bigint NOT NULL DEFAULT 1 | 同一工作的第幾次確認，從 1 起 |
| `asset_id` | bigint NOT NULL | 目標資產 |
| `account_id` | bigint NOT NULL DEFAULT 0 | 目標帳號 |
| `confirmed_by`、`confirmed_by_name` | bigint NOT NULL；varchar(100) NOT NULL DEFAULT '' | 確認者與當時的名稱快照 |
| `confirmed_transport` | varchar(16) NOT NULL | 確認當時的傳輸種類 |
| `confirmed_record_id`、`confirmed_algorithm`、`confirmed_fingerprint`、`confirmed_generation` | bigint；varchar(64)；varchar(128)；bigint，皆 NOT NULL DEFAULT | 確認當時的主機身分（記錄 ID、演算法、指紋、信任世代） |
| `accept_different_key` | boolean NOT NULL DEFAULT false | 確認者是否明確接受與原快照不同的金鑰 |
| `original_binding`、`original_transport`、`original_record_id`、`original_fingerprint`、`original_generation` | varchar(16)；varchar(16)；bigint；varchar(128)；bigint，皆 NOT NULL DEFAULT | 確認當時工作列上原有的綁定狀態與快照，供事後對照 |
| `original_initiator_id`、`original_initiator_unknown` | bigint NOT NULL DEFAULT 0；boolean NOT NULL DEFAULT false | 工作原發起者；無從得知時標記為未知 |
| `authz_version` | bigint NOT NULL DEFAULT 0 | 確認當時的權限世代 |
| `restore_generation` | varchar(64) NOT NULL DEFAULT '' | 確認當時的持久還原世代 |
| `client_ip` | varchar(64) NOT NULL DEFAULT '' | 確認請求的來源位址 |
| `created_at`、`started_at`、`consumed_at` | timestamptz，可空 | 建立、開始使用、消耗的時刻 |
| `outcome` | varchar(24) NOT NULL DEFAULT '' | 結果，model 註記的值域為空、`verified`、`verify_failed`、`identity_moved`、`commit_failed`、`unknown`；無 CHECK，值域由程式常數限定 |

索引：唯一索引 `idx_credential_host_identity_confirmations_job`＝`(kind, job_id, revision)`；一般索引 `idx_credential_host_identity_confirmations_consumed`＝`(kind, job_id, consumed_at)`。由 `20261027_credential_host_identity` 建立，升級後為空，不回填。本表不參與授權判定。

**承接流程中的寫入語義**：每次確認先在短交易內讀取並比對當下的主機身分，插入一列（`revision` 為該工作既有列數加一，`started_at` 與插入同一筆語句寫入），並與審計寫在同一交易；同一工作同時只允許一列未消耗（`consumed_at` 為空）的紀錄。交易外對目標做一次邏輯驗證，之後以條件式更新同時寫 `consumed_at` 與 `outcome`：驗證成功（`verified`）時，這次更新與工作本身的就位提交在同一交易，任一失敗則一起回滾、紀錄仍未消耗；驗證失敗（`verify_failed`）、確認到執行之間身分又變（`identity_moved`）、就位提交失敗（`commit_failed`）也各自消耗該列。服務啟動時，所有仍未消耗的紀錄一律收斂為 `unknown` 並寫入 `consumed_at`，不重放；之後同一工作可再確認，產生下一個 `revision`。已消耗的列不再改寫。逾期（終局失敗或已收束）的輪替成員只能經由這條已驗證的承接路徑就位。

---

### 75. credential_impact_confirmations（共用憑證修改的範圍外影響確認）

**表名**: `credential_impact_confirmations`；**檔案**: `backend/internal/model/credential.go`（`model.CredentialImpactConfirmation`）。**建表方式**: 增量 migration `20261029_credential_ownership`。

修改共用憑證（更正登記值、整組或拆分改密）前，若憑證另有掛載在操作者範圍外的資產，操作者須先取得一筆確認。本表只保存伺服器端的事實：當時的範圍外資產集合。該集合不出站，回應只有不透明確認識別與台數。**無外鍵、不 cascade**；憑證軟刪時由刪除交易同交易清掉該憑證的確認列。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | varchar(32)，主鍵 `credential_impact_confirmations_pkey` | 128 位元隨機十六進位，即回給操作者的不透明確認識別 |
| `credential_id` | bigint NOT NULL | 目標憑證（`credentials.id`） |
| `user_id` | bigint NOT NULL | 取得確認的操作者 |
| `operation` | varchar(16) NOT NULL，CHECK `operation IN ('set_secret','rotate')` | 確認所屬的動作 |
| `authz_version` | bigint NOT NULL DEFAULT 0 | 建立當時的權限版本 |
| `out_of_scope_asset_ids` | text NOT NULL DEFAULT '[]' | 建立當時的範圍外資產識別集合（JSON 陣列文字），只用於提交時比對 |
| `created_at` | timestamptz，可空 | 建立時間 |

索引：唯一索引 `idx_credential_impact_confirmations_actor`＝`(user_id, credential_id, operation)`，同一（操作者、憑證、動作）只保留一列，新確認以同交易刪除舊列取代。

**寫入語義**：提交時在憑證列鎖內重算範圍外集合；集合為空時不看確認；否則確認缺漏、已使用、操作者／憑證／動作不符，或當下集合超出確認保存的集合，一律拒絕並不留任何變更；集合縮小或相同則照常執行並刪除該列（單次使用）。本表不設時效。確認只證明操作者知情，不是授權，伺服器每次提交仍自行重算。


### 76. host_account_scans（主機帳號盤點紀錄）

**表名**: `host_account_scans`；**檔案**: `backend/internal/model/host_account_inventory.go`（`model.HostAccountScan`）。**建表方式**: 增量 migration `20261102_host_account_inventory`。

每次對一台資產發起的帳號盤點一列。**無外鍵、不 cascade**：資產刪除後紀錄保留供審計追溯。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial，主鍵 `host_account_scans_pkey` | |
| `asset_id` | bigint NOT NULL，索引 `idx_host_account_scans_asset` | 盤點的資產 |
| `platform` | varchar(16) NOT NULL，CHECK `platform IN ('posix','windows')` | 盤點平台（目前只執行 `posix`） |
| `identity_mode` | varchar(20) NOT NULL，CHECK `identity_mode IN ('default_account','executor')` | 登入模式：`default_account`（資產的預設帳號）｜`executor`（資產有堡壘機專用帳號掛載時以專用帳號登入） |
| `identity_account_id` | bigint NOT NULL | 發起時解析出的登入帳號（`asset_accounts.id`） |
| `initiated_by`／`initiated_by_name` | bigint NOT NULL／varchar(100) NOT NULL DEFAULT '' | 發起者與其名稱快照 |
| `api_token_id`／`api_token_name` | bigint NULL／varchar(100) NULL | 發起這次盤點的 API token 與其名稱快照；由登入工作階段發起者為空，不設外鍵。背景執行的結束稽核與重啟後的中斷稽核由此取回標示。增量 `20261225_executor_token_access` |
| `status` | varchar(16) NOT NULL，CHECK `host_account_scans_status_check`（`status IN ('queued','running','succeeded','partial','failed','interrupted','cancelled')`） | 狀態；`cancelled` 屬已結束，值域由增量 `20261225_executor_token_access` 加入 |
| `failure_reason` | varchar(48) NOT NULL DEFAULT '' | 結束原因碼（16 個，見 API 規格「主機帳號盤點 API」） |
| `privileged_groups` | text NOT NULL | 開始時的特權群組政策快照（逗號分隔） |
| `coverage` | text NOT NULL DEFAULT '[]' | 檢查範圍 JSON 陣列 `[{check, state, reason, count, duplicate_rows}]` |
| `accounts_total`／`privileged_total`／`unmanaged_privileged_total`／`reopened_total` | bigint NOT NULL DEFAULT 0 | 結束時的計數 |
| `started_at`／`finished_at`／`created_at` | timestamptz，可空 | |

索引：部分唯一索引 `uniq_host_account_scans_active`＝`(asset_id) WHERE status IN ('queued','running')`，同一資產至多一筆未結束的盤點；併發發起的第二筆因此失敗並轉為 409。服務啟動時把仍未結束的列改為 `interrupted`（原因 `INVENTORY_INTERRUPTED`）並寫結束審計。

### 77. host_account_findings（主機帳號盤點結果）

**表名**: `host_account_findings`；**檔案**: `backend/internal/model/host_account_inventory.go`（`model.HostAccountFinding`）。**建表方式**: 增量 migration `20261102_host_account_inventory`。

每台資產上每個主機帳號一列，保存最近一次盤點的判定與處置狀態。盤點結束交易內批次 upsert；上一次有、這一次沒有的帳號標 `present=false`。失敗的盤點不改動本表。**無外鍵、不 cascade**：資產刪除不連動刪除，讀取端以 `assets.deleted_at IS NULL` 過濾。是否已納管不存於本表，讀取時以 `asset_accounts` 的 `(asset_id, username)` 計算。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial，主鍵 `host_account_findings_pkey` | |
| `asset_id` | bigint NOT NULL | 資產 |
| `username` | varchar(256) NOT NULL | 主機上的帳號名（原樣保存） |
| `uid` | varchar(32) NOT NULL DEFAULT '' | POSIX uid 的十進位字串；同名多列取第一列 |
| `uid_conflict` | boolean NOT NULL DEFAULT false | 同名多列的 uid 不全相同 |
| `login_capable` | boolean NOT NULL DEFAULT false | 殼層可登入 |
| `privileged` | boolean NOT NULL DEFAULT false | 判定為特權 |
| `incomplete` | boolean NOT NULL DEFAULT false | sudo 規則讀取不完整，判定可能低估 |
| `present` | boolean NOT NULL DEFAULT true | 最近一次盤點仍存在於主機 |
| `privileged_reasons` | text NOT NULL DEFAULT '[]' | 特權理由碼 JSON 陣列（排序去重） |
| `status` | varchar(12) NOT NULL，CHECK `status IN ('open','ignored')` | 處置狀態 |
| `ignore_reason`／`ignored_by`／`ignored_by_name`／`ignored_at` | varchar(500)／bigint／varchar(100)／timestamptz | 忽略的理由、操作者與時間 |
| `ignored_reasons` | text NOT NULL DEFAULT '[]' | 忽略當下的特權理由快照，供判定是否自動重新開啟 |
| `alerted` | boolean NOT NULL DEFAULT false | 已計入未納管特權帳號告警且之後一直合格；不再合格時清除 |
| `first_seen_scan_id`／`last_seen_scan_id` | bigint NOT NULL | 首次與最近出現的盤點 |
| `first_seen_at`／`last_seen_at` | timestamptz NOT NULL | 首次與最近出現時間 |

索引：唯一索引 `idx_host_account_findings_asset_user`＝`(asset_id, username)`；部分索引 `idx_host_account_findings_open_privileged`＝`(asset_id) WHERE status = 'open' AND privileged AND present`，供全域未納管特權帳號清單的預設篩選。

### 78. executor_login_checks（堡壘機專用帳號測試登入結果）

**表名**: `executor_login_checks`；**檔案**: `backend/internal/model/executor_login_check.go`（`model.ExecutorLoginCheck`）。**建表方式**: 增量 migration `20261103_executor_login_checks`。

每個堡壘機專用帳號掛載最近一次測試登入的結果，一列；重測以主鍵覆蓋，不保留歷史（歷次執行見審計）。**無外鍵、不 cascade**：專用帳號被清除或更換後列留著，讀取端以當下掛載識別查詢，舊列自然不再出現。不存任何秘密、公鑰、指紋或遠端輸出。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `asset_account_id` | bigint NOT NULL，主鍵 `executor_login_checks_pkey` | 專用帳號掛載列（`asset_accounts.id`） |
| `asset_id` | bigint NOT NULL，索引 `idx_executor_login_checks_asset` | 資產 |
| `credential_id` | bigint NOT NULL | 測試當時所引用的憑證 |
| `credential_version_id` | bigint NOT NULL | 測試當時就位的秘密版本；掛載、憑證或就位版本與目前不同時，讀取端把結果標為過期 |
| `result` | varchar(64) NOT NULL DEFAULT '' | 空字串＝成功；否則為九個結果碼之一（`RULE_EXECUTOR_CHECK_*`，見 API 規格） |
| `method` | varchar(32) NOT NULL DEFAULT '' | 成功時的方式：`executor_root`｜`executor_sudo_nopasswd`｜`executor_sudo_password`；失敗為空字串 |
| `inventory_read` | varchar(16) NOT NULL DEFAULT '' | 盤點讀取的提權檢查：`ok`｜`denied`｜`not_needed`｜`not_checked`；`not_checked`＝沒有檢查（登入或改密權限檢查沒通過時一律如此）；`not_needed`＝專用帳號本身是 root，不需提權 |
| `checked_by`／`checked_by_name` | bigint NOT NULL DEFAULT 0／varchar(100) NOT NULL DEFAULT '' | 發起者與其名稱快照 |
| `checked_at` | timestamptz NOT NULL | 測試完成時間 |

值域由寫入端檢查（非法值拒寫），資料層不設 CHECK。

### 79. keystroke_records（鍵盤紀錄中繼資料）

**表名**: `keystroke_records`；**檔案**: `backend/internal/model/keystroke_record.go`（`model.KeystrokeRecord`）。**建表方式**: 增量 migration `20261105_keystroke_records`。

一個會話一列：平台已轉送出去的使用者輸入所存成的加密檔案之中繼資料，或「此會話類型不產生鍵盤紀錄」的判定紀錄。**無外鍵、不 cascade**：會話列被清除時，紀錄列與檔案各依自己的保留期處理。檔案本體在審計資料根下的 `keystrokes/YYYY-MM-DD/<record_uuid>.cxkr`，落地即密文。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial，主鍵 `keystroke_records_pkey` | |
| `record_uuid` | varchar(36) NOT NULL，唯一索引 `idx_keystroke_records_record_uuid` | 隨機 UUID；檔名與檔案標頭都用它 |
| `session_id` | bigint NOT NULL，唯一索引 `idx_keystroke_records_session_id` | 一個會話一列 |
| `protocol` | varchar(16) NOT NULL DEFAULT '' | 會話協定 |
| `status` | varchar(16) NOT NULL，索引 `idx_keystroke_records_status` | `recording`／`complete`／`incomplete`（行程異常中止）／`failed`／`purged`／`not_covered` |
| `coverage_reason` | varchar(32) NOT NULL DEFAULT '' | `not_covered` 時的原因碼：`k8s_logs_readonly`／`db_console`／`graphics_pending`／`file_transfer` |
| `file_path` | varchar(255) NOT NULL DEFAULT '' | 相對於鍵盤紀錄根目錄；清除後保留原值供稽核；`not_covered` 與未開檔的 `failed` 為空 |
| `file_key_enc` | text NOT NULL DEFAULT '' | 檔案金鑰（每份紀錄一把 256-bit）經欄位信封封存的密文；清除後為空字串（不是 NULL，信封遷移的 `<> ''` 謂詞會跳過它）。登記於 `allCipherRefs` 與 `envelopeMigrationTargets`，資料金鑰輪替只重包這一欄、檔案不重寫 |
| `failure_cause` | varchar(64) NOT NULL DEFAULT '' | 失敗原因碼：`KEYSTROKE_DIR_UNWRITABLE`／`KEYSTROKE_KEY_SEAL_FAILED`／`KEYSTROKE_FILE_CREATE_FAILED`／`KEYSTROKE_WRITE_FAILED`／`KEYSTROKE_WRITER_STALLED` |
| `writer_instance` | varchar(64) NOT NULL DEFAULT '' | 寫入者的實例識別（對帳用） |
| `event_count`／`byte_size`／`segment_count` | bigint NOT NULL DEFAULT 0 | 收尾或失敗時寫入的計數 |
| `started_at` | timestamptz NOT NULL | |
| `last_write_at` | timestamptz | 寫入端最多每 60 秒更新一次（心跳），供對帳判斷寫入者仍在 |
| `ended_at`／`purged_at` | timestamptz | |

值域由寫入端檢查，資料層不設 CHECK。對帳：啟動時與每 10 分鐘一次，把 `status = recording`、不在本行程活躍集合、且 `COALESCE(last_write_at, started_at)` 早於 5 分鐘前者改為 `incomplete`。保留期清除以 `COALESCE(ended_at, last_write_at, started_at)` 判定到期，`recording` 一律跳過。

### 80. api_tokens（個人 API 憑證）

**表名**: `api_tokens`；**檔案**: `backend/internal/model/api_token.go`（`model.APIToken`）。**建表方式**: 增量 migration `20261113_api_tokens`；`levels_recorded` 欄由增量 `20261118_api_token_role_level` 加入。

人類帳號為自己建立的管理 API 憑證，一把一列。**只存明文的 SHA-256 摘要**，明文只在建立回應中出現一次、不入庫。有效權限＝建立時授權的角色（第 81 節）與帳號當下的指派取交集，每次請求重新解析。名稱占用（未撤銷、未到期、還原世代與目前相同）的唯一性**不以索引表達**——是否到期隨時間改變，由建立流程在帳號層級鎖內判定。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial，主鍵 `api_tokens_pkey` | |
| `user_id` | bigint NOT NULL，外鍵 `fk_api_tokens_user` → `users(id)`；索引 `idx_api_tokens_user_revoked`＝`(user_id, revoked_at)` | 擁有者 |
| `name` | varchar(100) NOT NULL | 擁有者自訂名稱 |
| `token_hash` | varchar(64) NOT NULL，唯一索引 `idx_api_tokens_token_hash` | 明文的 SHA-256 摘要（hex）；不出現在任何回應 |
| `created_at` | timestamptz | |
| `expires_at` | timestamptz | NULL＝永不到期 |
| `last_used_at`／`last_used_ip` | timestamptz／varchar(50) NOT NULL DEFAULT '' | 最近一次成功認證的時間與來源；屬遙測，不作為閘門 |
| `revoked_at` | timestamptz | 撤銷時間；NULL＝未撤銷 |
| `revoked_by` | bigint，外鍵 `fk_api_tokens_revoker` → `users(id)` | 撤銷者 |
| `revoke_note` | text NOT NULL DEFAULT '' | 撤銷說明 |
| `restore_generation` | varchar(64) NOT NULL DEFAULT '' | 建立當下的還原世代；與目前世代不同即視為已因還原失效 |
| `levels_recorded` | boolean NOT NULL DEFAULT false | 建立時已逐角色記下層級；層級功能生效後建立的每一把（不論請求用哪一種寫法）皆為 true，加欄前的既有列由預設值取得 false，呈現為「升級前建立」。只供呈現，不參與任何判定。由增量 `20261118_api_token_role_level` 加入 |

### 81. api_token_roles（API 憑證授權的角色）

**表名**: `api_token_roles`；**檔案**: `backend/internal/model/api_token.go`（`model.APITokenRole`）。**建表方式**: 增量 migration `20261113_api_tokens`；`level` 欄由增量 `20261118_api_token_role_level` 加入。

一把 API token 建立時授權的角色集合與各角色的層級，以角色識別為準（不以名稱）。角色被刪除或帳號不再持有該角色時列仍保留，解析器取交集後自然不產生權限。層級決定該角色為哪一類請求提供能力：性質為讀的請求計入全部授權角色，性質為寫的請求只計入 `read_write` 的角色。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `api_token_id` | bigint NOT NULL，複合主鍵 `api_token_roles_pkey` 第一欄；外鍵 `fk_api_token_roles_token` → `api_tokens(id)` ON DELETE CASCADE | |
| `role_id` | bigint NOT NULL，複合主鍵第二欄；外鍵 `fk_api_token_roles_role` → `roles(id)` | |
| `level` | character varying(16) NOT NULL DEFAULT 'read_write' | 層級：`read`（唯讀）或 `read_write`（讀寫）；建立後不修改。讀取時 `read_write` 以外的值（含不認得的值）一律視為唯讀。加欄前的既有列由預設值取得 `read_write` |


### 82. notification_messages（通知內容）

**表名**: `notification_messages`；**檔案**: `backend/internal/model/notification_delivery.go`（`model.NotificationMessage`）。**建表方式**: 增量 migration `20261120_notification_delivery_layer`。表所有權歸稽核模組（audit），其他模組只經稽核模組的排入介面寫入。

指令告警與系統事件的一則通知一列。產生點只寫識別碼與參數，狀態為 `pending`；投遞程序分派時解析名稱、決定站內路徑，為每個收得到的通道建立一筆不帶快照的待投遞紀錄（第 69 節），狀態轉為 `dispatched`。系統安全告警不寫本表。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial PRIMARY KEY | 主鍵 |
| `category` | varchar(32) NOT NULL，CHECK `notification_messages_category_check`（`command_alert`／`system_event`） | 類別 |
| `event_key` | varchar(64) NOT NULL | 事件鍵（指令告警為 `command_alert`） |
| `alert_id` | bigint NULL，索引 `idx_notification_messages_alert` | 指令告警的告警列；外鍵 `fk_notification_messages_alert` → `command_alerts(id)`，`ON DELETE CASCADE`；CHECK `notification_messages_alert_ref`：指令告警必填 |
| `severity` | varchar(10) NOT NULL，CHECK `notification_messages_severity_check`（`high`／`medium`／`low`） | 分級 |
| `occurred_at` | timestamptz NOT NULL | 事件發生時間 |
| `actor_user_id` | bigint NULL | 操作者 |
| `actor_name` | varchar(255) NOT NULL DEFAULT `''` | 操作者名稱（分派時解析，之後不變） |
| `target_kind`、`target_id`、`target_name` | varchar(32)／varchar(128)／varchar(255) NOT NULL DEFAULT `''` | 目標的種類、識別碼與名稱 |
| `params` | text NOT NULL DEFAULT `'{}'` | 事件參數（JSON）；分派時補上解析出的名稱 |
| `name_refs` | text NOT NULL DEFAULT `'{}'` | 待解析的名稱參照（JSON：參數鍵 → 識別碼種類與識別碼） |
| `link_path` | varchar(512) NOT NULL DEFAULT `''` | 站內路徑；送出時接上對外基準網址組成連結 |
| `degraded` | boolean NOT NULL DEFAULT false | 事件未登錄或參數不合契約時以降級內容送出 |
| `state` | varchar(16) NOT NULL DEFAULT `'pending'`，CHECK `notification_messages_state_check`（`pending`／`dispatched`／`failed`）；部分索引 `idx_notification_messages_pending`（`created_at`，`state = 'pending'`） | 分派狀態 |
| `dispatch_attempts` | integer NOT NULL DEFAULT 0 | 分派嘗試次數 |
| `lease_until` | timestamptz NULL | 分派租約到期時刻 |
| `fail_reason` | varchar(32) NOT NULL DEFAULT `''`，CHECK `notification_messages_fail_reason_check`（空字串／`category_unknown`／`dispatch_error`） | 分派失敗的原因 |
| `dispatched_at` | timestamptz NULL | 分派完成時刻 |
| `created_at` | timestamptz NOT NULL；索引 `idx_notification_messages_state_created`（`state, created_at`） | 建立時間 |

**清除**：每日保留清理刪除 `state` 為 `dispatched` 或 `failed`、建立超過 30 天、且已沒有 `pending`／`retrying` 待投遞紀錄的內容列，連同其待投遞紀錄（同一交易）。30 天是程式常數，不是政策鍵。指令告警的內容列另隨告警列連帶刪除（外鍵）。

### 83. webauthn_credentials（passkey）

**表名**: `webauthn_credentials`；**檔案**: `backend/internal/model/webauthn.go`（`model.WebAuthnCredential`）。**建表方式**: 增量 migration `20261201_webauthn`。表所有權歸身分模組（identity）。

帳號登錄的一把 passkey（登入第二步的第二因子），一個帳號多列。「帳號有第二因子」定義為 `users.totp_enabled` 為真，或本表至少有一列（不論登錄當下的網域是否與目前相同），由單一函式即時判定，`users` 不存彙總欄位。公鑰不是機密，明文保存，不依賴資料金鑰。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial PRIMARY KEY | 主鍵 |
| `user_id` | bigint NOT NULL，索引 `idx_webauthn_credentials_user_id` | 所屬帳號；外鍵 `fk_webauthn_credentials_user` → `users(id)`，`ON DELETE CASCADE` |
| `name` | varchar(64) NOT NULL | 名稱；去掉頭尾空白後 1 到 64 個字元，同一帳號內不分大小寫不重複（由登錄流程判定，不以索引表達） |
| `credential_id` | bytea NOT NULL，唯一索引 `idx_webauthn_credentials_credential_id` | 驗證器回傳的憑證識別碼 |
| `public_key` | bytea NOT NULL | 憑證公鑰（COSE 編碼） |
| `sign_count` | bigint NOT NULL DEFAULT 0 | 簽章計數器；只在新值較大時寫入 |
| `rp_id` | varchar(253) NOT NULL | 登錄當下的網域。與目前網域不同的列不出現在驗證選項，清單標示目前無法使用 |
| `transports` | varchar(255) NOT NULL DEFAULT `''` | 驗證器宣告的傳輸方式，逗號分隔 |
| `aaguid` | bytea NULL | 裝置類別識別碼 |
| `backup_eligible`、`backup_state` | boolean NOT NULL DEFAULT false | 備份資格與備份狀態旗標 |
| `user_verified` | boolean NOT NULL DEFAULT false | 最近一次是否做了使用者驗證 |
| `created_at` | timestamptz NOT NULL | 加入時間 |
| `last_used_at` | timestamptz NULL | 最後使用時間 |

### 84. webauthn_challenges（passkey 挑戰值）

**表名**: `webauthn_challenges`；**檔案**: `backend/internal/model/webauthn.go`（`model.WebAuthnChallenge`）。**建表方式**: 增量 migration `20261201_webauthn`。表所有權歸身分模組（identity）。

passkey 登錄、驗證與確認的伺服器端挑戰值。存活 5 分鐘，只能取用一次：取用以「找到該列並比對帳號、用途、流程綁定與到期時間，全部相符才以同一組條件刪除且影響列數為 1」為準，比對不符不刪任何列。同一帳號、同一枚發起憑證、同一用途至多一列（新的取代舊的）；每個帳號未用完的挑戰值有總數上限，超過時淘汰最舊的。服務每次啟動時清空本表，升級前或還原自備份的挑戰值不能在之後使用；管理者停用多因素驗證時一併刪除該帳號的列。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial PRIMARY KEY | 主鍵 |
| `challenge_hash` | varchar(64) NOT NULL，唯一索引 `idx_webauthn_challenges_challenge_hash` | 挑戰值的 SHA-256；原文不入庫 |
| `user_id` | bigint NOT NULL | 所屬帳號；外鍵 `fk_webauthn_challenges_user` → `users(id)`，`ON DELETE CASCADE` |
| `flow_binding` | varchar(64) NOT NULL | 發起請求所持憑證的 SHA-256；取用時須出示同一枚憑證 |
| `purpose` | varchar(32) NOT NULL，CHECK `webauthn_challenges_purpose_check`（`login`／`register`／`enroll_register`／`confirm_register`／`confirm_totp`／`confirm_delete`） | 用途；`(user_id, flow_binding, purpose)` 唯一索引 `idx_webauthn_challenges_flow` |
| `target_credential_id` | bigint NULL | 只用於刪除前的確認：被保護的那一把；外鍵 `fk_webauthn_challenges_target` → `webauthn_credentials(id)`，`ON DELETE CASCADE` |
| `session_data` | text NOT NULL | 驗證狀態（JSON），保存時不含挑戰值原文；自助登錄另記 `x_confirmed`（發出時帳號已有第二因子並經過確認），未經確認發出者在完成時若帳號已有第二因子即拒絕 |
| `rp_id` | varchar(253) NOT NULL | 發出當下的網域 |
| `expires_at` | timestamptz NOT NULL，索引 `idx_webauthn_challenges_expires_at` | 到期時刻；取用時另行檢查，不依賴清除的時點 |
| `created_at` | timestamptz NOT NULL | 發出時刻 |

清除：服務每次啟動時清空整張表；每 10 分鐘的定期工作刪除已過期的列（與外部單一登入的流程狀態、交棒憑證同一個工作）；管理端停用多因素驗證時同一筆交易刪除該帳號全部列。

### 85. executor_host_provisions（專用帳號的佈署紀錄）

**表名**: `executor_host_provisions`；**檔案**: `backend/internal/model/executor_host_job.go`（`model.ExecutorHostProvision`）。**建表方式**: 增量 migration `20261222_executor_host_jobs`。

平台在主機上建立或接管的專用帳號，每個專用帳號掛載至多一列。沒有列的專用帳號是由管理者自行在主機上準備的，行為與本表加入前相同。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `asset_account_id` | bigint NOT NULL，主鍵 `executor_host_provisions_pkey` | 專用帳號掛載列；外鍵 `fk_executor_host_provisions_account` → `asset_accounts(id)`，`ON DELETE CASCADE` |
| `origin` | varchar(16) NOT NULL，CHECK `executor_host_provisions_origin_check`（`created`／`adopted`） | 主機上的帳號由平台建立，或接管既有帳號；登錄時照操作者的選擇，主機回報後以主機的為準 |
| `marker` | varchar(32) NOT NULL，CHECK `executor_host_provisions_marker_check`（32 個小寫十六進位字元） | 掛載建立時產生的隨機識別，平台建立帳號時寫進主機帳號的註解欄；不是秘密 |
| `state` | varchar(16) NOT NULL，CHECK `executor_host_provisions_state_check`（`pending`／`deployed`） | 已登錄意圖、主機尚未確認完成，或主機已完成 |
| `host_uid` | bigint NULL | 主機回報的 uid，保存前驗過形狀；`deployed` 時必有值，`pending` 時主機回報過也會有值 |
| `host_home` | varchar(255) NULL | 主機回報的家目錄，保存前驗過形狀；有值的時機同 `host_uid` |
| `source_restriction` | text NOT NULL DEFAULT '' | 最近一次確認寫進公鑰行的來源位址清單（逗號分隔）；空字串＝沒有限定。`state` 為 `deployed` 且 `source_uncertain` 為否時才可信 |
| `source_uncertain` | boolean NOT NULL DEFAULT false | 上一次要寫的清單與 `source_restriction` 不同，而主機端沒有得到確定的結果：主機上是舊清單還是新清單不確定。增量 `20261224_executor_host_source_mode` |
| `deployed_public_key` | text NOT NULL DEFAULT '' | 最近一次寫到主機上的公鑰（型別與本體，不含註解）；公鑰不是秘密，重新佈署與移除時據此辨認主機上平台寫的那一行 |
| `source_account_id` | bigint NULL | 最近一次佈署所用的登入帳號（`asset_accounts.id`），不設外鍵 |
| `deployed_at` | timestamptz NULL | 最近一次佈署完成時刻 |

資產帳號的清除是軟刪除（只填 `deleted_at`），不會觸發外鍵的連帶刪除；清除路徑須自行刪除本列。

### 86. executor_host_jobs（專用帳號主機動作的工作）

**表名**: `executor_host_jobs`；**檔案**: `backend/internal/model/executor_host_job.go`（`model.ExecutorHostJob`）。**建表方式**: 增量 migration `20261222_executor_host_jobs`。

一次送出的動作與選項；選項送出時決定，執行期間不變。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial PRIMARY KEY | 主鍵 |
| `action` | varchar(16) NOT NULL，CHECK `executor_host_jobs_action_check`（`provision`／`redeploy`／`remove`／`verify`／`attach`） | 掛上共用憑證（attach）、建立、重新佈署、在主機上移除、只做測試登入與盤點 |
| `key_source` | varchar(16) NOT NULL DEFAULT ''，CHECK `executor_host_jobs_key_source_check`（空、`generate`／`generate_shared`／`shared`） | 鑰匙取得方式：每台各自產生、產生一把供這批共用、選用既有共用鑰；其餘動作為空 |
| `shared_credential_id` | bigint NULL | 共用鑰匙的憑證（選用者，或送出時新建者），不設外鍵 |
| `account_name` | varchar(32) NOT NULL DEFAULT '' | 專用帳號名；選用既有共用鑰時為空，名稱取自憑證 |
| `adopt` | boolean NOT NULL DEFAULT false | 是否明確選擇接管既有帳號 |
| `source_mode` | varchar(16) NOT NULL DEFAULT ''，CHECK `executor_host_jobs_source_mode_check`（空、`keep`／`apply`／`none`） | 來源限定的選擇：維持各台目前的設定、套用安全政策現在的清單、不限定；不寫公鑰行的 `remove` 與 `verify` 為空。增量 `20261224_executor_host_source_mode`，取代 `restrict_source` |
| `source_unknown_mode` | varchar(16) NOT NULL DEFAULT ''，CHECK `executor_host_jobs_source_unknown_mode_check`（空、`skip`／`apply`／`none`） | 選了 `keep` 而不知道某一台目前的設定時的處理：先不做、套用現在的清單、不限定；不適用時為空。增量同上 |
| `source_restriction` | text NOT NULL DEFAULT '' | `source_mode` 或 `source_unknown_mode` 為 `apply` 時，送出當下安全政策 `executor_source_addresses` 的快照；每一台實際要寫的清單在項目上 |
| `run_inventory` | boolean NOT NULL DEFAULT true | 完成後是否發起盤點 |
| `run_login_check` | boolean NULL | 僅 attach 有值，掛上後是否接著測試登入與盤點。未指定時由服務寫入 true，run_inventory 存同值。 |
| `confirmed_total` | bigint NULL | 選用共用鑰匙時送出確認的總台數 |
| `item_count` | bigint NOT NULL，CHECK `executor_host_jobs_item_count_check`（1 到 500） | 項目數 |
| `initiated_by` | bigint NOT NULL，索引 `idx_executor_host_jobs_initiated_by` | 發起者 |
| `initiated_by_name` | varchar(100) NOT NULL DEFAULT '' | 發起者名稱快照 |
| `api_token_id`／`api_token_name` | bigint NULL／varchar(100) NULL | 送出這個工作的 API token 與其名稱快照；由登入工作階段送出者為空，不設外鍵。重試記的是送出重試的那一次。背景執行寫的稽核由此取回標示。增量 `20261225_executor_token_access` |
| `first_connection_total` | bigint NULL | 送出時沒有主機金鑰紀錄的資產數（只計會執行的）；升級前的工作與只掛載不測試的工作為空，與 0 台分開。增量同上 |
| `first_trust_alerted`／`late_first_trust_alerted` | boolean NULL | 首次信任告警是否已由某個項目認領：前者涵蓋送出時就算作第一次連線的，後者涵蓋送出後才成為第一次連線的；空值視為還沒有認領。增量同上 |
| `authorization_id` | bigint NULL | 背景授權脈絡（`credential_job_authorizations`，來源種類 `executor_host`），不設外鍵 |
| `status` | varchar(16) NOT NULL，CHECK `executor_host_jobs_status_check`（`running`／`completed`／`cancelled`） | 由項目彙總 |
| `retry_of_job_id` | bigint NULL | 以重試開出時所沿用的原工作 |
| `cancelled_by` | bigint NULL | 取消者 |
| `cancelled_at` | timestamptz NULL | 取消時刻；取消時仍有執行中的項目者，待其結束才轉為 `cancelled` |
| `created_at` | timestamptz | 送出時刻 |
| `ended_at` | timestamptz NULL | 全部項目結束的時刻 |

### 87. executor_host_job_items（專用帳號主機動作的逐台項目）

**表名**: `executor_host_job_items`；**檔案**: `backend/internal/model/executor_host_job.go`（`model.ExecutorHostJobItem`）。**建表方式**: 增量 migration `20261222_executor_host_jobs`。

| 欄位 | 型別／約束 | 說明 |
|---|---|---|
| `id` | bigserial PRIMARY KEY | 主鍵 |
| `job_id` | bigint NOT NULL | 所屬工作；外鍵 `fk_executor_host_job_items_job` → `executor_host_jobs(id)`，`ON DELETE CASCADE`；與 `status` 組成索引 `idx_executor_host_job_items_job_status` |
| `asset_id` | bigint NOT NULL | 資產；部分唯一索引 `uniq_executor_host_job_items_active`（`status IN ('queued','running')`）使同一資產同時至多一個未結束的項目 |
| `source_account_id` | bigint NULL | 送出時決定的登入帳號；只做測試登入與盤點，或找不到登入帳號而略過時為空 |
| `source_account_origin` | varchar(16) NOT NULL，**無預設值**，CHECK `executor_host_job_items_source_account_origin_check`（`default`／`specified`） | 登入帳號取自資產當下的預設，或由操作者指定。只做測試登入與盤點時不需要登入帳號，填 `specified`；沒有指定而資產沒有預設帳號時仍為 `default`，所以不能由空的 `source_account_id` 推斷來源。寫入時必須明確填入，漏填會被拒。增量 `20261224_executor_host_item_account_origin`，當時的既有列補為 `specified` |
| `executor_account_id` | bigint NULL | 本項目登錄或操作的專用帳號掛載。送出時就略過的項目不記，即使這台已有專用帳號也為空。排入執行的項目，送出時已有專用帳號的在送出時記下，建立時新登錄的在登錄時記下；重試重新部署、測試登入與盤點，以及原項目送出時已有或已登錄過專用帳號的建立，沿用原項目的值；重試移除，以及還沒登錄過或已撤回登錄的建立，記現在的。執行前比對，不同就不連線 |
| `provision_origin` | varchar(16) NOT NULL DEFAULT ''，CHECK `executor_host_job_items_provision_origin_check`（空、`created`／`adopted`） | 送出移除時確認過的帳號來源；其他動作，以及主機上已移除、只剩清除平台設定的項目為空。執行前與當下的紀錄比對，不同就不連線。增量 `20261224_executor_host_item_provision_origin` |
| `provision_ref` | varchar(64) NOT NULL DEFAULT '' | 排入執行的項目所處理對象的 SHA-256 摘要，執行前一併比對；送出時就略過的項目為空。移除為部署紀錄的摘要，只剩清除平台設定的項目也有值（此時 `provision_origin` 為空）；其他動作為專用帳號的摘要（掛載與帳號名），送出時沒有專用帳號的先為空，登錄成功時寫入，撤回登錄時清空。重試重新部署、測試登入與盤點，以及原項目有摘要的建立，沿用原項目的摘要，不一定是這次重試送出時的現況。改密與金鑰輪替不影響它。增量 `20261224_executor_host_item_provision_ref` |
| `source_restriction` | text NOT NULL DEFAULT '' | 這一台要寫進公鑰行的來源位址清單，送出時算好；空字串＝不限定。增量 `20261224_executor_host_source_mode` |
| `status` | varchar(16) NOT NULL，CHECK `executor_host_job_items_status_check`（`queued`／`running`／`succeeded`／`failed`／`skipped`／`cancelled`／`interrupted`） | 項目狀態；與 `id` 組成索引 `idx_executor_host_job_items_status`，供工作者依序認領 |
| `current_step` | varchar(16) NOT NULL DEFAULT '' | 目前或最後的步驟（`register`、`connect`、`host`、`record`、`login_check`、`inventory`、`clear`） |
| `failed_step` | varchar(16) NOT NULL DEFAULT '' | 失敗時停在哪一步 |
| `reason_code` | varchar(64) NOT NULL DEFAULT '' | 略過、失敗、取消或中斷的原因碼 |
| `diagnostic` | text NOT NULL DEFAULT '' | 主機端腳本回報的錯誤訊息，合計最多 4,000 字元；超過時截斷，最後一列為 `[truncated]`，計入上限。內容是主機上工具的原文，可能出現公鑰與家目錄路徑。只給對該資產有專用帳號管理權限者，不進稽核，結束 30 天後清空 |
| `debug_info` | text NOT NULL DEFAULT '' | 登入主機之後、取得 root 之前就失敗時的偵錯資訊，JSON 文字，至多 4 KiB；其他情形為空字串。欄位見 `docs/API_SPEC.md` 的「偵錯資訊」。不含密碼、金鑰、sudo 規則全文與指令輸出全文，主機訊息的片段在存入前就已遮蔽。讀取權限與 `diagnostic` 相同，不進稽核與伺服端日誌，不提供給 API token，結束 30 天後清空。執行中就有值時，表示失敗已定案、偵錯查詢還沒結束。增量 `20261231_executor_host_item_debug_info` |
| `step_results` | text NOT NULL DEFAULT '[]' | 各步驟結果（JSON 陣列：步驟、結果、原因碼、提示旗標、時刻、主機回報的帳號來源、登入時送出的是金鑰或密碼、是否曾有主機訊息、是否曾有偵錯資訊、取得 root 失敗的細分 `cause`、測試登入結果）；偵錯查詢期間「連線」一步另有 `settled`（這一次登錄了專用帳號、建了佈署紀錄、標了來源不確定，以及開始時的帳號名與佈署紀錄來源），供服務重新啟動後完成退回，正常收尾時移除，不進任何回應；重試時據此判斷哪些步驟已完成 |
| `inventory_scan_id` | bigint NULL | 發起的盤點（`host_account_scans.id`） |
| `retry_of_item_id` | bigint NULL | 重試時所接續的原項目 |
| `correlation_id` | varchar(64) NOT NULL DEFAULT '' | 配對主機動作的開始與結束稽核 |
| `first_connection` | boolean NULL | 送出時是否算作第一次連線；升級前的項目為空。增量 `20261225_executor_token_access` |
| `dial_started_at` | timestamptz NULL | 第一次撥號之前記下的時刻（主機動作、測試登入與工作帶起的盤點），寫入後不變；為空即從未開始連線。記不下來就不撥號。增量同上 |
| `host_key_decision` | varchar(16) NULL，CHECK `executor_host_job_items_host_key_decision_check`（`matched`／`adopted`／`mismatch`） | 最近一次的主機金鑰判定：相符、沿用同位址既有紀錄、不符。增量同上 |
| `first_trust_host`／`first_trust_port`／`first_trust_algorithm`／`first_trust_fingerprint`／`first_trust_at` | varchar(255)／bigint／varchar(64)／varchar(128)／timestamptz，皆可空 | 這個項目讓平台第一次信任的主機金鑰：連線位址、演算法、指紋與時刻。增量同上 |
| `first_trust_address_token_id`／`first_trust_address_token_name` | bigint NULL／varchar(100) NULL | 首次信任當時，設定該連線位址的 API token 與其名稱快照。增量同上 |
| `claimed_at` | timestamptz NULL | 工作者認領的時刻，每項期限自此起算 |
| `started_at`、`ended_at` | timestamptz NULL | 嘗試開始與結束時刻 |
| `created_at`、`updated_at` | timestamptz | 建立與更新時刻 |

---

## 已知 model 與 baseline 差異（維護注意）

> 以下是 model 與 baseline 之間仍然成立的差異。

1. **GORM tag 只是文件，不再建立任何東西**。46 張表由 baseline 的 `CREATE TABLE` 建出，其餘由增量 migration 建出，
   `AutoMigrate` 已自產品程式碼移除（AST 守衛 `TestNoAutoMigrateInProductionCode` 釘住零命中）。
   **改 model 的欄位必須同步改 `baseline_schema_*.go`**——沒有任何東西會依 tag 補欄，
   缺欄的症狀要到執行期第一次查詢才以 `column does not exist` 出現在生產。
   守衛：`schema_parity_test.go`（離線第 1 層，欄位名雙向比對，不可被 skip）。
2. **partial unique index 在 model tag 上表達不出來**。`users.username`／`users.email`／
   `assets.name`／`asset_accounts` 兩條／`data_keys` 一條／`audit_failure_events` 一條等，
   實際約束皆為 partial（多數是 `WHERE deleted_at IS NULL`），而 model tag 只能寫
   `uniqueIndex` 或 `index`。**權威定義在 DDL（baseline 或增量 migration）**；9 條核心不變式
   （6 條 baseline＋2 條來自離機儲存增量 migration＋1 條來自查詢主控台增量 migration 的
   `idx_session_commands_event_id`）另以 `pg_get_indexdef` 逐字比對釘在
   `baseline_parity_pg_test.go` 的 `baselineStructuralAssertions`。
3. **CHECK 約束同樣只由建表語句承載**（26 條：13 條 baseline＋2 條來自離機儲存增量 migration
   ＋3 條來自查詢主控台增量 migration＋1 條來自群組映射增量 migration 的
   `chk_group_role_mapping_source`＋1 條來自輸出規則 direction 增量 migration
   ＋5 條來自權限模型增量 migration＋1 條來自權限附證增量 migration 的 `permission_state_events_kind_check`）。GORM 不產出 inline CHECK，故
   `chk_auth_target`／`chk_authz_subject_xor`／`chk_approver_scope_*`／`singleton = 1`／
   三個枚舉 CHECK 全部由建表語句承載。放寬任何一條，不合法的列就寫得進去而無錯誤。
4. **種子資料不在 schema 比對的射程內**。16 條內建告警規則由 `baseline_seed.go` 依 baseline（12 條）、direction 增量（2 條）與 subject 增量（2 條）階段寫入；
   `pg_dump --schema-only` 的等價比對**完全看不到它們**，故其內容（尤其 `protocols` 分佈）
   須另行驗證，見 `assertBuiltinAlertRules`。

---

## 規劃中（尚未實作）

目前無。

### 輸出掃描的告警與停用紀錄

輸出告警沿用 `command_alerts` 與既有 AlertSink，kind=rule、command 空字串；reason_code 的
`o1:<base36 count>` 記同（規則、會話）5 秒窗內命中次數，triggered_at 為首命中時間。
不存命中原文或位移；通知與 syslog 只帶既有識別／規則／次數／時間資料。
有界旁路佇列溢出時，既有 AuditLogService 留一筆 `audit_logs`：action=`output_scan_disabled`
（20 字元，沿用既有欄寬）、resource=session、resource_id=會話主鍵，details 為
`{"session_id":<會話主鍵>,"reason":"queue_overflow"}`；不含輸出原文，不新增 schema。


### 主體投影失效事件唯一性

增量遷移 `20260921_principal_integrity` 不新增欄位：
`idx_failure_events_single_open` 保留其他機制每機制僅一筆未結案事件，排除
`principal_state_integrity`；新增 `idx_failure_events_principal_open`，對該機制以
`cause_params::jsonb->>'table'` 保證每登記項僅一筆未結案事件。
服務層投影狀態列 actor 記 `system`，操作者由既有 HTTP 稽核列承擔。

### Agent 會話名稱快照增量（2026-09-22）

`sessions.agent_token_name varchar(100) NULL` 保存建線交易當下 token 名稱；只在 `BindAgentSessionPrincipal` 讀取已驗證的 token 時賦值一次，讀取端不得 join token 現值。migration `20260922_agent_session_token_name` 只加欄，既有會話維持 NULL；Down 不刪欄／不回填，停用讀寫須部署舊版應用。既有授權欄、IssueConnectGrant 與閘序不變。

### 憑證背景工作授權增量（2026-10-17）

`credential_job_authorizations`（歸 asset）：背景工作（排程計畫、批次、輪替）的發起者授權脈絡，**不可變列**——修改計畫時新增一列、修訂號遞增，舊列保留。欄位：`schema_version`（讀到未知值即拒絕恢復）、`source_kind`（`plan`｜`batch`｜`rotation`｜`executor_host`，CHECK；`executor_host` 為專用帳號主機動作的工作，由增量 `20261222_executor_host_jobs` 重建約束加入）、`source_id`、`revision`、`actor_id`／`actor_kind`／`actor_name`、`auth_source`（`request`｜`audit_backfill`｜`reauthorized`｜`manual_candidate`｜`manual_run`；`manual_run` 為手動執行計畫時以點擊者為發起者另存的一列，計畫本身的脈絡引用不變）、`authz_version`（建立當下的權限世代，觀察快照）、`capabilities`（確認的能力鍵，JSON；執行重驗時以它決定要驗哪些能力，空或損毀時退回預設）、`target_bound`（建立當下保存的資產 ID 快照，JSON；空陣列表示依來源設定動態展開。批次的這一欄是選定目標的資產，供範圍化檢視者的批次列表與詳情判定可見性；由批次發起的拆分輪替，這一欄是選定的資產，成員所在資產不在其中即停止派送）、`target_mount_bound`（範圍化發起者儲存憑證目標計畫時，該憑證當下全部掛載的上界：資產帳號列識別的升冪 JSON 陣列；全域發起者與升級前的列為空字串；增量 `20261031_change_secret_scope_columns`）、`restore_generation`（建立當下的持久還原世代，空字串＝建立於還原世代出現之前；執行前與目前世代比對，不符即停止背景派送，見備份與還原營運文件）、`confirmed_at`。**它不是一張票**：執行時一律以發起者當下的能力重驗；`authz_version` 只是觀察快照，`capabilities` 決定重驗的能力集合，`restore_generation` 是背景派送的隔離條件，都會影響行為，不可當成純稽核附註。

引用欄：`change_secret_plans.authorization_id`、`change_secret_batches.authorization_id`、`credential_rotations.authorization_id`、`change_secret_candidates.authorization_id`；升級前的舊批次、輪替、候選保持 NULL，不補任何主體；具權者可手動補跑輪替成員或重試一般候選來承接（輪替承接新增一列 `auth_source=reauthorized` 的授權脈絡並掛到輪替上）。`credential_rotation_members.dispatch_claimed_at`／`dispatch_authz_version` 記錄最近一次遠端步驟放行的時刻與當時的權限世代。

目標指紋：`change_secret_candidates.target_fingerprint`、`credential_rotation_members.target_fingerprint`（`varchar(64) NOT NULL DEFAULT ''`）保存候選或成員建立當下的目標雜湊（位址、通道、掛載、帳號、憑證引用的雜湊，不含任何秘密）。發起者失去權限後，只有已確認下達、建立未滿 24 小時、指紋仍與目前目標相符、且工作所綁定的主機身分仍等於資產當下的主機金鑰記錄的候選或成員，才可進行僅驗證並提交本地狀態的有限收斂；指紋為空字串（升級前建立的舊資料）不放行。具權者手動重試舊候選通過重驗時，只對尚無指紋者補記當下目標的指紋（已有指紋不覆寫），並新增一列 `auth_source=manual_candidate` 的授權脈絡。目標指紋本身的定義不變，仍不含主機金鑰。主機身分另由工作列上的綁定快照（見下一節）承載：有限收斂在撥號前查庫，工作列須為 `bound` 且快照的記錄 ID、信任世代、指紋與演算法全部等於自身列當下的值，自身列不得處於待重新記錄（WinRM 工作沒有主機金鑰可比，只比對傳輸種類）；記錄缺失、待重新記錄、世代或指紋改變、傳輸種類與資產當下有效通道不同、或升級前建立且秘密已送出或結果未知而沒有歷史身分（`legacy`）的工作，一律以「主機身分變更」為由停止，不進入有限驗證；查詢失敗歸「無法判定」。放行時的審計理由含 `host_identity_match`。提交本地狀態的交易內會在取得主機金鑰信任鎖後再比對一次，不符即回滾並保留候選。

有限驗證告警去重：`change_secret_candidates.recovery_alerted_at`、`credential_rotation_members.recovery_alerted_at`（`timestamp with time zone`，可空；增量 `20261023_credential_recovery_alert`）記錄該候選或成員第一次進入有限收斂、發出「進入有限驗證」告警的時刻。發送前以條件式更新（僅在欄為 NULL 時寫入）搶下發送權，並行的手動重試與排程只會有一方發出；更新失敗，或更新落空後讀不到該欄已有值，一律照發告警，失敗方向是重複而不是遺漏。去重以候選、成員為單位，同一帳號之後的新候選或新輪替會各自發一次。升級時既有列為 NULL，正處於有限收斂中的候選或成員至多再發一次。

升級說明：欄位與表都在同一支 migration 內建立，未發版環境升級時不需額外步驟；欄位以空字串預設，既有列不回填，因此升級前建立的候選與成員在發起者失權時不會進入有限收斂；一般候選由具權者在候選清單重試，進行中輪替的成員由具權者在輪替頁逐台補跑承接。`restore_generation` 同樣在這支 migration 內建立；資料步驟回填的授權列記升級當下的持久還原世代（升級前已還原過的部署，既有排程不因世代為空而停擺）。

### 憑證主機身分增量（2026-10-19）

增量 `20261027_credential_host_identity`，把改密候選與輪替成員綁到「首次送出秘密時的那一台主機」，之後的重試、驗證與提交都核對同一個身分。涉及三組欄位：

- `asset_host_keys.trust_generation`（`bigint NOT NULL DEFAULT 1`）：主機信任世代，推進規則見第 13 節。
- `change_secret_candidates`、`credential_rotation_members` 的綁定欄：`host_key_binding`（`legacy`｜`pending`｜`bound`）、`host_key_transport`（`ssh`｜`winrm`）、`host_key_record_id`、`host_key_algorithm`、`host_key_fingerprint`、`host_key_generation`、`host_key_bound_at`，另有停止通知去重鍵 `host_identity_alerted_key`。`legacy` 是升級前列的欄位預設；新版建立的列為 `pending`；`pending` 在首次金鑰交換、送出任何認證之前，於主機金鑰信任鎖內的短交易改寫為 `bound` 並寫入快照。快照欄在 `bound` 之前為零值，migration 不回填快照。
- `credential_rotation_members.secret_sent_at`：派送標記，單調（只由 NULL 寫成時刻，不覆寫、不清除），見第 51 節。

**升級前成員的保守標記**：migration 對 `legacy` 且標記為空的成員，依既有證據（成員狀態、候選列、改密紀錄）寫入派送標記，判準見版本一覽。已留下送出證據的升級前成員維持 `legacy`，撥號前停止，系統不會自動把它綁到目前的主機身分；沒有證據的升級前成員標記維持 NULL，之後首次派送時照常綁定。沒有留下證據的歷史無從得知，系統不補全。

**世代的邊界**：世代由應用程式推進，資料庫層沒有觸發器。混版期間舊版服務的採用或重置，以及直接改表的操作，都不會推進世代，新版因此看不出該主機的信任已變；因此升級前應先停掉所有舊版實例。

**人工承接紀錄**：第 74 節的表保存逐工作、只驗證的承接證據；它不改寫工作列的原快照，也不隨一般候選轉正被刪除。
