package main

import (
	"regexp"
	"strings"
	"testing"
)

// 下載路徑的站台設定守衛：關閉緩衝、把 X-Accel-Buffering 往外傳，並且不破壞外層的標頭設定。
// nginx 只在當層完全沒有 proxy_set_header／add_header 時才繼承外層，所以區塊內一行都不能寫。

// checkDownloadLocation 回傳全部問題，空表示通過。
func checkDownloadLocation(body string) []string {
	ds, err := scanNginxDirectives(body)
	if err != nil {
		return []string{"剖析失敗：" + err.Error()}
	}
	var problems []string
	got := map[string]string{}
	header := ""
	for _, d := range ds {
		last := lastContext(d)
		if !strings.HasPrefix(last, "location ~ ") || !strings.Contains(last, "/downloads/") {
			continue
		}
		if n := len(d.Context); n < 3 || d.Context[n-2] != apiLocationHeader || !isServerHeader(d.Context[n-3]) {
			problems = append(problems, "區塊不在 server > location /api 之內："+strings.Join(d.Context, " > "))
		}
		if header != "" && header != last {
			problems = append(problems, "下載路徑的區塊不只一個")
		}
		header = last
		got[d.Name] = strings.TrimSpace(d.Args)
	}
	if header == "" {
		return append(problems, "找不到下載路徑的區塊")
	}
	for name, want := range map[string]string{"proxy_pass": refreshProxyPassWant, "proxy_buffering": "off", "proxy_pass_header": "X-Accel-Buffering"} {
		if got[name] != want {
			problems = append(problems, name+" 應為 "+want+"，實為 "+got[name])
		}
	}
	for _, name := range []string{"add_header", "proxy_set_header"} {
		if _, ok := got[name]; ok {
			problems = append(problems, "區塊內不得有 "+name)
		}
	}
	re, err := regexp.Compile(strings.TrimPrefix(header, "location ~ "))
	if err != nil {
		return append(problems, "路徑樣式無法解析："+err.Error())
	}
	for p, want := range map[string]bool{
		"/api/v1/sessions/1001/downloads/3": true, "/api/v1/sessions/1001/downloads": false,
		"/api/v1/sessions/1001/files": false, "/api/v1/sessions/1001/downloads/3/x": false, "/x/api/v1/sessions/1/downloads/1": false,
	} {
		if re.MatchString(p) != want {
			problems = append(problems, "路徑 "+p+" 的比對結果不符")
		}
	}
	return problems
}

func TestNginxDownloadLocation(t *testing.T) {
	body := readDeployFile(t, refreshTimeoutConf)
	if p := checkDownloadLocation(body); len(p) != 0 {
		t.Fatalf("下載路徑的設定不符：\n%s", strings.Join(p, "\n"))
	}
	for name, change := range map[string][2]string{
		"開啟緩衝":   {"proxy_buffering off;", "proxy_buffering on;"},
		"沒有外傳":   {"proxy_pass_header X-Accel-Buffering;", ""},
		"多寫標頭":   {"proxy_pass_header X-Accel-Buffering;", "proxy_pass_header X-Accel-Buffering; add_header X-A b;"},
		"多寫轉送標頭": {"proxy_pass_header X-Accel-Buffering;", "proxy_pass_header X-Accel-Buffering; proxy_set_header Host x;"},
		"路徑過寬":   {"/downloads/[0-9]+$ {", "/downloads/ {"},
	} {
		changed := strings.Replace(body, change[0], change[1], 1)
		if changed == body {
			t.Fatalf("%s：設定裡找不到要改的地方", name)
		}
		if len(checkDownloadLocation(changed)) == 0 {
			t.Errorf("%s：守衛沒有發現", name)
		}
	}
}
