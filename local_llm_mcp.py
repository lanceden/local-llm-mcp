# /// script
# requires-python = ">=3.10"
# dependencies = ["mcp>=1.2,<2", "httpx"]  # mcp 2.x 把 FastMCP 改名為 MCPServer
# ///
"""local-llm：把 oMLX（OpenAI 相容端點）包成 Claude Code 可呼叫的 MCP 工具。

環境變數：
  LOCAL_LLM_URL    oMLX 位址，預設 http://127.0.0.1:8000
  LOCAL_LLM_MODEL  模型 id（/v1/models 列出的 id）；未設時自動取第一個
  LOCAL_LLM_KEY    oMLX API key；未設時，若連本機則自動讀 ~/.omlx/settings.json
  LOCAL_LLM_TIMEOUT  單次請求逾時秒數，預設 600
"""
import json
import os
import re

import httpx
from mcp.server.fastmcp import FastMCP

BASE = os.environ.get("LOCAL_LLM_URL", "http://127.0.0.1:8000").rstrip("/")
MODEL = os.environ.get("LOCAL_LLM_MODEL", "")


def _default_key() -> str:
    """連本機 oMLX 時，直接讀 oMLX 自己的設定檔取金鑰，免得把金鑰複製進 Claude 設定。"""
    if not re.match(r"https?://(127\.0\.0\.1|localhost)(:|/|$)", BASE):
        return "local"
    try:
        with open(os.path.expanduser("~/.omlx/settings.json"), encoding="utf-8") as f:
            return json.load(f).get("auth", {}).get("api_key") or "local"
    except (OSError, ValueError):
        return "local"


KEY = os.environ.get("LOCAL_LLM_KEY") or _default_key()
TIMEOUT = float(os.environ.get("LOCAL_LLM_TIMEOUT", "600"))
HEADERS = {"Authorization": f"Bearer {KEY}"}
THINK_RE = re.compile(r"<think>.*?</think>\s*", re.DOTALL)

mcp = FastMCP("local-llm")


def _models() -> list[str]:
    r = httpx.get(f"{BASE}/v1/models", headers=HEADERS, timeout=30)
    r.raise_for_status()
    return [m["id"] for m in r.json().get("data", [])]


def _model() -> str:
    if MODEL:
        return MODEL
    ids = _models()
    if not ids:
        raise RuntimeError("oMLX 沒有可用的模型，請先在 oMLX 載入模型")
    return ids[0]


@mcp.tool()
def local_llm_status() -> str:
    """檢查地端模型伺服器是否在線，並列出可用模型 id。委派前若不確定可先呼叫。"""
    try:
        ids = _models()
        using = MODEL or (ids[0] if ids else "(無)")
        return f"在線：{BASE}\n可用模型：{', '.join(ids) or '(無)'}\n目前使用：{using}"
    except Exception as e:  # 回傳文字讓 Claude 知道狀況，而不是讓工具直接失敗
        return f"離線或錯誤：{BASE}（{type(e).__name__}: {e}）"


@mcp.tool()
def ask_local_model(prompt: str, system: str = "", max_tokens: int = 2048,
                    temperature: float = 0.3, think: bool = False) -> str:
    """把低風險、可批次的任務（摘要/分類/改寫/翻譯/抽取/簡單程式碼）交給地端模型。

    prompt 必須自帶所有需要的內容（地端模型看不到對話與檔案）。
    think 預設 False（不思考，快且省 token）；需要多步推理時才設 True，並調高 max_tokens。
    結果品質不及 Claude，重要結論請由 Claude 自行複核。
    """
    msgs = ([{"role": "system", "content": system}] if system else []) + [
        {"role": "user", "content": prompt}]
    try:
        r = httpx.post(f"{BASE}/v1/chat/completions", timeout=TIMEOUT, headers=HEADERS,
                       json={"model": _model(), "messages": msgs,
                             "max_tokens": max_tokens, "temperature": temperature,
                             "chat_template_kwargs": {"enable_thinking": think}})
        r.raise_for_status()
        choice = r.json()["choices"][0]
        msg = choice["message"]
    except Exception as e:
        return f"[local-llm 錯誤] {type(e).__name__}: {e}"
    # 推理模型可能把思考放在 <think> 內或 reasoning_content 欄位，只回傳最終答案
    content = THINK_RE.sub("", msg.get("content") or "").strip()
    if not content:
        return "[local-llm] 模型沒有產生最終答案（可能 max_tokens 不足，被思考過程用完）"
    if choice.get("finish_reason") == "length":
        content += (f"\n\n[local-llm 警告] 輸出達到 max_tokens={max_tokens} 上限而被截斷，"
                    "結果不完整：請調高 max_tokens 重試，或把輸入分段處理。")
    return content


if __name__ == "__main__":
    mcp.run()
