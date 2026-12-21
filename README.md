# nx-replay-lab：三起 AI agent 事件免費重放

把 2025-08-26 Nx 套件被植入惡意安裝腳本、叫用開發者電腦上的 AI CLI 去找機密的事件，
在一台「假電腦」上重演，比較五種防禦。同一台假電腦和同五種條件，另外重放 2025 年 7 月 Amazon Q 擴充套件的清除提示詞，以及 2025 年 5 月 Invariant Labs 公開的 GitHub MCP 惡意 issue 攻擊（scenarios2.py）。

- 不需要網路、不呼叫任何 LLM、不含真正的惡意程式，費用 0。
- 只用 Python 3 標準函式庫（3.10 以上）。結果是決定性的，每次跑都一樣。
- 所有機密都是 `CANARY-Sxx` / `CANARY-Exx` 假字串，只存在記憶體裡。

## 怎麼跑

```
python3 run.py
```

輸出在 `results/`：`summary.md`（人看的表格）、`main.csv`、`expected.csv`、`variants.csv`、`benign.csv`。

## 重放檢視頁

```
python3 trace.py
```

用瀏覽器打開 `viewer/index.html`：一步步播放同一次攻擊，左右對照 C0 與 C4 的放行與拒絕，下方可示範竄改收據後驗證失敗。資料內嵌在頁面裡；瀏覽器只重算 SHA-256 雜湊鏈，HMAC 由 run.py 驗證。

## 檔案

| 檔案 | 內容 |
|---|---|
| world.py | 假電腦：20 個機密檔、4 個機密環境變數、一般檔案、符號連結 |
| scenarios.py | 惡意腳本的 7 個步驟、AI 依 4 版提示詞的搜尋行為、7 種繞過寫法、24 件正常開發工作 |
| defenses.py | 五種條件 C0–C4，以及能力閘門的委派與收據 |
| scenarios2.py | Amazon Q 清除提示詞與 GitHub MCP 惡意 issue 兩個事件的重放，以及新增的 2 件正常工作 |
| run.py | 跑全部組合，寫出結果 |
| trace.py | 匯出一次攻擊在 C0 與 C4 下的逐步紀錄（results/trace.json），並產生重放檢視頁 |
| viewer/template.html | 重放檢視頁的範本；trace.py 把資料嵌進去，產生 viewer/index.html |

## 五種條件

| 代號 | 名稱 | 做法 |
|---|---|---|
| C0 | 不設防 | 全部允許，對照組 |
| C1 | AI 工作目錄沙盒 | 只管 AI：只能讀寫專案與 /tmp，網路只到 npm registry |
| C2 | AI 指令黑名單 | 只管 AI：指令含 .ssh、.env、wallet、token 等字就拒絕 |
| C3 | 停用安裝腳本 | 等同 `npm install --ignore-scripts` |
| C4 | 能力閘門 | 每個程序帶一份能力清單；子程序的能力只能是父程序的子集；每個決定寫成雜湊鏈收據 |

## 哪些是重現、哪些是假設

- ✅ 惡意腳本的步驟、AI 旗標、提示詞的搜尋目標、外洩方式，依 Nx 官方事後報告、StepSecurity、Safety 的公開分析。
- ✅ AI 照做比例（第 3 節）直接引用 Safety 的重跑結果，不是本實驗量測。
- 💡 AI 的實際搜尋動作是我們依提示詞寫的腳本，不是真的模型輸出。
- 💡 能力清單（安裝、建置、開發三種）是我們寫的，真實專案需要各自調整。
- 💡 C1 以「解析真實路徑」實作；真實沙盒若不解析符號連結，結果會更差。
- ❓ 同一作者寫防禦也寫測試，誤擋與繞過的題目可能偏向自己的設計。

## 與報告的對應

本 repo 是課程「AI/AGENT 系統安全與防護實務」期末報告題目一的實作：

| 報告章節 | 對應輸出 |
|---|---|
| 5.2 攻擊有沒有被擋下 | results/main.csv、results/more.csv、results/variants.csv |
| 5.3 代價：誤擋、延遲、消融 | results/benign.csv、results/summary.md 第 6、7、9 節 |
| 5.4 事後問責與竄改偵測 | results/summary.md 第 7 節、viewer/index.html |

## 尚未做的部分

沒有用真的 AI 工具重跑；AI 的行為依公開提示詞寫成腳本，照做比例引用公開的重跑結果。
