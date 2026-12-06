# Provider Discovery (Phase 3.9.2)

Date: 2026-12-06. No credentials printed.

| Provider | Path | Status |
| --- | --- | --- |
| fcc-codex | `C:\Users\Administrator\.local\bin\fcc-codex.exe` | **Unusable** — wrapper requires `codex` CLI, which is not installed (`npm i -g @openai/codex` needed; also needs OpenAI auth). |
| claude | `C:\Users\Administrator\.local\bin\claude.exe` (2.1.337) | Installed; `claude -p` returns **"Not logged in"** → **authentication blocked**. |
| codex | — | Not installed. |
| gemini/ollama/llm/aichat/aider/qwen/goose/kiro/crush/opencode | — | Not found. |

**Result:** No authenticated, usable real-model provider is currently available.
- `fcc-codex` (Kimi path) cannot run without `codex`.
- `claude` adapter is implemented (`iaaf/providers/claude.py`) but unauthenticated.

**Blocker (owner action):** either `claude` `/login`, or install+authenticate `codex` (for fcc-codex), or provide another provider's credentials. No mock response is counted as real. External-anchor fail-closed behavior unchanged.

The Claude adapter is ready; once authenticated, run:
`py -m iaaf.cli run --repo <disposable> --provider claude --rounds 1`