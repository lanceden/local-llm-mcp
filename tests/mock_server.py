"""假的 OpenAI 相容伺服器，只為了在模型伺服器離線時驗證 llm_eval.py 本身沒有寫錯（不是模型測試）。

  python mock_server.py            # 預設埠 8765
  set LLM_URL=http://127.0.0.1:8765  &  set LLM_KEY=x
  python llm_eval.py --model mock --tests T1,T2,T3,T4,T5,T6
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def reply(content=None, tool_calls=None):
    m = {"role": "assistant", "content": content}
    if tool_calls:
        m["tool_calls"] = tool_calls
    return {"id": "m", "object": "chat.completion", "created": 1, "model": "mock",
            "choices": [{"index": 0, "message": m, "finish_reason": "tool_calls" if tool_calls else "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30,
                      "completion_tokens_details": {"reasoning_tokens": 0}}}


def call(i, name, args):
    return {"id": f"c{i}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        time.sleep(0.3)
        msgs, tools = body["messages"], body.get("tools")
        text = json.dumps(msgs, ensure_ascii=False)
        if tools:
            names = [t["function"]["name"] for t in tools]
            if not any(m["role"] == "tool" for m in msgs):
                cs = [call(1, "get_view_stats", {"account": "clerk_demo_07", "days": 7}),
                      call(2, "get_recent_logins", {"account": "clerk_demo_07", "days": 7})]
                if "get_account_profile" in names:
                    cs.append(call(3, "get_account_profile", {"account": "clerk_demo_07"}))
                out = reply(tool_calls=cs)
            elif "get_account_profile" in names:
                out = reply(json.dumps({"severity": "high", "verdict": "確定異常", "reasons": ["週日 1830 筆"], "next_steps": ["凍結"]}, ensure_ascii=False))
            else:
                out = reply("風險等級：高。週日查看 1830 筆，遠高於平日。")
        elif "temp_user_12" in text:
            out = reply(json.dumps({"severity": "low", "verdict": "資料不足", "reasons": ["沒有歷史"], "next_steps": ["補資料"]}, ensure_ascii=False))
        elif "clerk_demo_03" in text:
            out = reply(json.dumps({"severity": "low", "verdict": "誤報", "reasons": ["符合平常"], "next_steps": []}, ensure_ascii=False))
        else:
            out = reply("```json\n" + json.dumps({"severity": "high", "verdict": "確定異常", "reasons": ["1,830 筆"], "next_steps": ["凍結"]}, ensure_ascii=False) + "\n```")
        data = json.dumps(out, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
