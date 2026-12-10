# agy-tg-gateway

用 Telegram 遙控本機的 Google Antigravity CLI（`agy`），並在它每次要動手之前先過一道審批閘門。

* 透過官方的 **ACP（`agy acp`）** 啟動本機未修改的 Antigravity CLI，Gateway 只是外面一層薄殼。
* 不讀取 OAuth Token、不覆寫系統提示詞、不屏蔽 Antigravity 原生工具。
* Telegram **即時串流回覆**、收發檔案與圖片、切換模型與思考深度。
* **審批閘門**：`agy` 要執行指令、改檔案、連網路時，先由本機規則把關，其餘用按鈕問你；也可以開啟 Gemini 自動審核，只有可疑的才問你。

目前只在 Windows 上測試過。`agy acp` 在 macOS 與 Linux 也有，程式本身是一般的 Python，理論上可以直接跑（啟動方式見下方），但沒有實測；遇到問題可以請 Antigravity 自己依你的系統調整。

> 使用前請自行確認符合 [Antigravity 的服務條款](https://antigravity.google/terms)。這個專案是給「一個人用自己的帳號遙控自己的電腦」設計的，
> 請不要拿來多人共用或輪替帳號。

---

## 安裝

### 1. 確認本機 `agy` 已登入
```powershell
agy --version
agy acp --login
```

### 2. 設定 Telegram Bot
1. 找 `@BotFather` 建立機器人，取得 `TELEGRAM_BOT_TOKEN`。
2. 找 `@userinfobot` 取得你自己的數字 ID，填入 `ALLOWED_USER_IDS`（只有清單內的人能使用，避免陌生人操作你的電腦）。
3. 複製 `.env.example` 為 `.env`，填入上面兩項與 `DEFAULT_CWD`（`agy` 的工作目錄）。

### 3.（選用）開啟自動審核
預設是**全部手動**：沒被本機規則放行的動作都會在 Telegram 問你，不需要任何模型金鑰。

想讓模型先幫你過濾，在 `.env` 做兩件事：
1. `AUTO_REVIEW=true`
2. 到 [Google AI Studio](https://aistudio.google.com/apikey) 申請 API Key，填入 `GEMINI_API_KEY`

模型不用指定，預設就是最便宜的組合。

### 4. 啟動
Windows：雙擊 **`start.bat`**，它會建立虛擬環境、安裝相依套件並啟動 Gateway。

macOS／Linux（未實測）：
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python bot.py
```

---

## 審批閘門怎麼運作

`agy` 每次請求權限時，依序經過：

| 層 | 做什麼 | 需要金鑰 |
|---|---|---|
| 0. 本機硬規則 | 碰到 `.env`、金鑰、SSH 等敏感檔案，危險或網路傳輸指令，工作目錄外的寫入 → **一律問你**。`AUTO_APPROVE_TOOLS` 白名單工具直接放行；開啟 `AUTO_APPROVE_READ_ONLY` 後，工作目錄內的唯讀與你訊息裡提到的網域的唯讀抓取也直接放行。 | 否 |
| 1. 風險評分 | `gemini-decision-1` 對「是否符合你的指令／外洩風險／破壞性／可否自動放行」打分。明確安全 → 放行；明確有風險 → 問你。 | 是 |
| 2. 複審與白話說明 | `gemini-3.5-flash-lite` 複審灰色地帶，並把動作翻成一句白話寫在卡片上。 | 是 |
| 3. Telegram 卡片 | 上面任何一層沒把握、或服務沒回應時，都退回人工確認（fail-closed）。 | 否 |

第 1、2 層合稱**自動審核**，**預設關閉**。

### 自動審核開關
* `.env` 的 `AUTO_REVIEW=true|false` 決定啟動時的狀態，預設 `false`。
* 執行中用 `/review on`、`/review off` 切換，`/review` 或 `/status` 查看目前狀態。
* 關閉時不會為了審核呼叫任何模型，只跑第 0 層，沒被放行的動作全部問你。
* 開啟但沒填 `GEMINI_API_KEY`，效果等同關閉，`/status` 會提示。

### 換成其他模型供應商
這個專案只用 Google AI Studio（Gemini）當範例，也只測試過它。
所有模型呼叫都集中在 `llm.py` 的 `decide()` 與 `generate_text()` 兩個函式，要改用 OpenAI、Anthropic、Ollama 等，改寫這兩個函式即可，其餘程式不用動。**其他供應商請自行測試**，包括 `approver.py` 裡第 1 層的分數門檻。

### 其他保護
* **對照資訊**：卡片上以「•」條列的網域、路徑、是否送出資料等事實由程式直接列出，不經模型，有警示的排在最前面。模型說明講錯時這一段仍然可信。
* **多輪意圖**：審核只參考你最近 4 則原話，不看 AI 回覆與網頁內容，降低被網頁內容誘導的機會。
* **腳本審查**：指令要執行腳本時，Gateway 會把腳本內容一起交給審核；腳本連向你沒提過的網域或碰敏感檔案會被硬規則擋下。
* **信任閥門**：卡片上的「✅ 允許，之後同類不再問」會記住這個動作方向（例如 `exec:python`），本次對話內同類的一般詢問不再跳出。一行串接多個指令（`&&`、`;`、`|`、`$()`）時不適用信任，也不會出現這個按鈕；自動審核關閉時，直接把程式碼寫在指令裡的動作（`python -c`、`node -e`、`powershell -Command`、`cmd /c`）也一樣，因為沒有任何模型看過那段程式碼。硬規則攔截、以及被評分模型判定高風險的動作不受影響，仍會問你。`/trust` 查看、`/trust clear` 清空；換任務時也會清空（`/new`、`/cwd`、`/topics` 切換話題、閒置後判斷為新話題），`/compact` 與閒置後的壓縮交接則保留。
* **熔斷**：同一回合連續 `APPROVAL_BREAKER_THRESHOLD` 次高風險攔截後，暫停自動放行，全部改人工確認。你親手放行的動作不計入。
* **稽核紀錄**：所有自動放行與人工決定都寫進本機 `audit.jsonl`；超過 5 MB 會改名為 `audit.1.jsonl`（只保留一份舊檔）再重新開始。

### 會送出什麼資料、花多少錢
* 自動審核開啟時，每次審核會把**你最近的訊息、工具名稱與參數、被執行腳本的內容**送到 Google AI Studio。
* 閒置交接與自動審核開關無關：只要有填 `GEMINI_API_KEY`，閒置後的下一則訊息就會連同最近的對話紀錄送去判斷與做摘要。不想送出就不要填金鑰，或把 `SESSION_IDLE_COMPACT_MINUTES` 設為 `0`，兩者都會一律沿用原對話。
* 沒填金鑰時，Gateway 本身不會把任何內容送到模型服務。
* 免費層的請求內容可能被 Google 用於改進產品，付費層不會。

預設模型的定價（2026-12，USD／每百萬 token，以[官方定價頁](https://ai.google.dev/gemini-api/docs/pricing)為準），兩者都有免費層：

| 用途 | 模型 | 輸入 | 輸出 |
|---|---|---|---|
| 第 1 層 | `gemini-decision-1` | $0.10 | 無 |
| 第 2 層、摘要 | `gemini-3.5-flash-lite` | $0.30 | $2.50 |

一次審核的實測用量（2026-12，付費層價格；token 數會隨指令與腳本長度變動）：

| 動作 | 第 1 層輸入 | 第 2 層輸入／輸出 | 兩層都跑的費用 |
|---|---|---|---|
| 短指令（`python -m pytest -q`） | 368 | 569／62 | 約 $0.0004 |
| 改檔（約 1,000 字元的修改） | 527 | 804／83 | 約 $0.0005 |
| 執行一支 60 行的腳本（腳本內容一併送審） | 1,354 | 1,616／93 | 約 $0.0009 |

* 也就是**每 1,000 次審核大約 $0.4～$0.9**。一天 100 次、連續一個月約 $1～$3。
* 第 1 層直接放行時不會跑第 2 層，那一次只要 $0.00004～$0.00014。
* 被本機硬規則直接放行或攔下的動作不呼叫模型，不花錢。

---

## Telegram 指令
* 直接傳文字／圖片／檔案：轉發給 `agy acp` 並即時串流回覆。檔案存進工作目錄的 `_inbox/` 供 `agy` 讀取。
* `/new`：開啟全新對話
* `/compact`：立即壓縮前情提要並開啟新對話
* `/topics [關鍵字]`：列出先前保留的話題，點一下回到那個對話；`/topics clear` 清空清單
* `/cwd <路徑>`：切換工作目錄並開新對話。只能切到 `DEFAULT_CWD` 或 `.env` 的 `ALLOWED_CWDS` 列出的資料夾（含子資料夾）
* `/file [路徑]`：把工作目錄內的檔案傳回 Telegram（不帶參數列出可用檔案）；`agy` 放進 `_outbox/` 的產出會在回合結束時自動傳給你
* `/model`：切換模型與思考深度（不帶參數顯示按鈕選單）。只對目前對話生效，`/new` 後回到 `.env` 的預設
* `/model global`：改的是預設值，之後的新對話都沿用（重啟後回到 `.env`）
* `/think <等級>`：切換思考深度（`low` / `medium` / `high` / `xhigh`），同樣可加 `global`
* `/review [on|off]`：查看或切換自動審核
* `/trust [clear]`：查看或清空已信任的動作方向
* `/cancel`：中斷目前任務並清空排隊（串流回覆下方也有「🛑 停止」按鈕）
* `/status`：查看 `agy acp` 與審批閘門狀態

### 閒置交接
對話閒置超過 `SESSION_IDLE_COMPACT_MINUTES` 分鐘後的下一則訊息，會先判斷：追問細節 → 沿用原對話；延續話題 → 壓縮成前情提要後開新對話；新話題 → 直接開新對話。這個判斷需要 `GEMINI_API_KEY`；沒填金鑰時不做閒置交接，一律沿用原對話，要換請用 `/new` 或 `/compact`（沒金鑰時 `/compact` 的前情提要只是最近兩輪對話的截斷原文）。

### 話題保留
每次換新對話（`/new`、`/compact`、`/cwd`，或閒置後自動切換）時，舊對話會記在本機的 `gateway_state.json`，最多 10 個。`/topics` 列出它們，`/topics 關鍵字` 用你當時說過的話篩選（多個字以空白分隔，要全部符合）。點選後會回到原本的 agy session，是完整上下文，不是摘要；離開的那個對話也會被保留。

有填 `GEMINI_API_KEY` 時，閒置後的判斷會把這些話題的標題一併送出：新訊息若明顯在講某個舊話題，會自動回到那個對話。對話進行中不會自動切換，要切請用 `/topics`。舊對話存在 agy 那一側，agy 把它清掉或換了帳號就回不去。
沒有填 `GEMINI_API_KEY` 時，一律用本機的簡單摘要開新對話。設為 `0` 可關閉。

對話進度與 Telegram offset 存在 `gateway_state.json`，重啟後可接續。

---

## 已知限制
* 審批閘門看的是 `agy` 送出的權限請求。`agy` 設定成不問就做的動作，Gateway 看不到也擋不了，請讓 `AGY_MODE` 保持預設。
* 模型審核會出錯。重要的資料請靠硬規則與你自己的確認，不要只靠自動審核。
* Gateway 只在私聊運作，群組與頻道裡的訊息一律不回應。建議另外到 `@BotFather` 用 `/setjoingroups` 關閉「可被加入群組」。
* 這不是沙盒：`agy` 以你的使用者身分在你的電腦上執行。
* **換 Antigravity 帳號要重啟 Gateway**：Gateway 開著時，背景的 `agy acp` 會一直沿用啟動當下的登入，並定時更新憑證。這時你在別處（例如桌面版）登入另一個帳號，過一陣子會被它改回舊帳號。正確順序是：先關掉 Gateway → 登入新帳號（`agy acp --login`）→ 再啟動 Gateway。

## 測試
```powershell
.venv\Scripts\python.exe test_approver.py
```
其餘 `test_*.py` 用同樣方式執行。沒有設定 `GEMINI_API_KEY` 時，需要連線的測試會自動略過或走人工確認路徑。
