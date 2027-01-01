// 遠端桌面剪貼簿的訊息：三語逐字比對。這些句子說明有沒有送出、為什麼、接下來怎麼做，
// 長度與折行都量過，改動時要一併檢查畫面。
import { describe, it, expect } from 'vitest'
import zhTW from '../locales/zh-TW.json'
import enUS from '../locales/en-US.json'
import jaJP from '../locales/ja-JP.json'

const LOCALES = { 'zh-TW': zhTW, 'en-US': enUS, 'ja-JP': jaJP }

const COPY = {
  'guacClient.pastedToRemote': {
    'zh-TW': '已送出。遠端沒有出現文字時，請點一下要貼上的位置，再用該程式的貼上方式（多數是 Ctrl+V）。',
    'en-US': 'Sent. If the text does not appear on the remote desktop, click where you want it and paste the way that program expects (usually Ctrl+V).',
    'ja-JP': '送信しました。リモートに文字が表示されない場合は、貼り付ける場所をクリックし、そのアプリの貼り付け操作（多くは Ctrl+V）を行ってください。',
  },
  'guacClient.localClipboardNoText': {
    'zh-TW': '本機剪貼簿裡沒有文字，沒有送出任何內容。這裡只能貼文字，不能貼圖片或檔案。',
    'en-US': 'There is no text on your clipboard, so nothing was sent. Only text can be pasted here, not images or files.',
    'ja-JP': 'ローカルのクリップボードに文字がないため、何も送信していません。貼り付けられるのは文字だけで、画像やファイルは貼り付けられません。',
  },
  'guacClient.readClipboardFailed': {
    'zh-TW': '瀏覽器沒有允許讀取本機剪貼簿，沒有送出任何內容。請再按一次，出現詢問時選擇允許；沒有出現時，到網站設定開啟。',
    'en-US': 'Your browser did not allow reading your clipboard, so nothing was sent. Try again and choose Allow if asked. If you are not asked, turn on clipboard access in the site settings of your browser.',
    'ja-JP': 'ブラウザーがクリップボードの読み取りを許可しなかったため、何も送信していません。もう一度押し、確認が出たら許可してください。出ない場合は、サイト設定で有効にしてください。',
  },
  'guacClient.clipboardUnavailable': {
    'zh-TW': '這個網址不是 HTTPS，瀏覽器不提供剪貼簿功能，沒有送出任何內容。請改用 HTTPS 網址，或請管理員協助。',
    'en-US': 'This address does not use HTTPS, so your browser does not provide clipboard access and nothing was sent. Use the HTTPS address, or ask your administrator for help.',
    'ja-JP': 'このアドレスは HTTPS ではないため、ブラウザーのクリップボード機能を使えず、何も送信していません。HTTPS のアドレスを使うか、管理者に相談してください。',
  },
  'guacClient.remoteCopyNeedsHttps': {
    'zh-TW': '這個網址不是 HTTPS，瀏覽器不提供剪貼簿功能，遠端的文字沒有放進本機。請改用 HTTPS 網址，或請管理員協助。',
    'en-US': 'This address does not use HTTPS, so your browser does not provide clipboard access and the remote text was not put on your clipboard. Use the HTTPS address, or ask your administrator for help.',
    'ja-JP': 'このアドレスは HTTPS ではないため、ブラウザーのクリップボード機能を使えず、リモートの文字をローカルに入れていません。HTTPS のアドレスを使うか、管理者に相談してください。',
  },
  'transferCapability.clipboardSendDenied': {
    'zh-TW': '這條連線不允許把本機文字貼到遠端。安全政策若已調整，要重新連線才會生效。',
    'en-US': 'This connection does not allow pasting local text into the remote desktop. If the security policy has changed, reconnect to apply it.',
    'ja-JP': 'この接続では、ローカルの文字をリモートに貼り付けることは許可されていません。セキュリティポリシーが変更された場合は、再接続すると反映されます。',
  },
  'transferCapability.clipboardRecvDenied': {
    'zh-TW': '這條連線不允許把遠端的文字取回本機。安全政策若已調整，要重新連線才會生效。',
    'en-US': 'This connection does not allow copying text from the remote desktop. If the security policy has changed, reconnect to apply it.',
    'ja-JP': 'この接続では、リモートの文字をローカルに取り込むことは許可されていません。セキュリティポリシーが変更された場合は、再接続すると反映されます。',
  },
  'guacClient.remoteTextKept': {
    'zh-TW': '「{name}」有新複製的文字，還沒放進本機剪貼簿，以免蓋掉現有內容。要用時，請到「{name}」頁籤按「取遠端剪貼簿」。',
    'en-US': 'New text was copied on "{name}". It has not been put on your clipboard, to avoid replacing what may be there. To use it, go to the "{name}" tab and select Get Remote Clipboard.',
    'ja-JP': '「{name}」で新しい文字がコピーされました。現在の内容を上書きしないよう、ローカルのクリップボードにはまだ入れていません。使う場合は、「{name}」タブで「リモートのクリップボードを取得」を押してください。',
  },
  'guacClient.sameNameTab': {
    'zh-TW': '{name}（第 {n} 個頁籤）',
    'en-US': '{name} (tab {n})',
    'ja-JP': '{name}（左から {n} 番目のタブ）',
  },
}

describe('遠端桌面剪貼簿的訊息', () => {
  const rows = Object.entries(COPY).flatMap(([key, texts]) => Object.entries(texts).map(([locale, text]) => [locale, key, text]))

  it('9 個鍵乘 3 種語言都有比對', () => {
    expect(rows).toHaveLength(27)
  })

  it.each(rows)('%s %s', (locale, key, text) => {
    const [group, name] = key.split('.')
    expect(LOCALES[locale][group][name]).toBe(text)
  })
})
