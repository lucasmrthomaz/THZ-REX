# ADR-0003: Integração THZ-REX com EcoLLM & OpenCode Overlay

- **Status:** Superseded by [ADR-0004](0004-ecollm-v0.2-alignment-init-e2e.md)
- **Data:** 2026-12-10
- **Nota (2026-12-28):** O EcoLLM v0.2 ([ADR-0006](https://github.com/lucasmrthomaz/EcoLLM)) descontinuou o OpenCode Overlay (`opencode_run`) para focar 100% em economia de tokens no Antigravity. Esta ADR permanece apenas para histórico; o fluxo ativo de delegação e instalação está definido na ADR-0004.
- **Contexto:** O THZ-REX já opera como servidor MCP standalone para o Antigravity/Gemini. Para permitir que tarefas pesadas de RE sejam delegadas ao OpenCode (via EcoLLM OpenCode Overlay) com acesso direto às 11 tools do THZ-REX, o binário precisa ser registrado como MCP server **dentro** do próprio OpenCode, e o overlay precisa manter os chats visíveis para auditoria.

## Decisões

1. **Registro do THZ-REX como MCP server no OpenCode (`opencode.jsonc`)**
   - Arquivo de configuração: `~/.config/opencode/opencode.jsonc` (Windows: `%USERPROFILE%\.config\opencode\opencode.jsonc`).
   - Schema correto: entrada `mcp.<name>` diretamente sob a chave `"mcp"` (sem chave intermediária `"servers"`).
   - Tipo `local`, `enabled: true`, comando via `cmd /c` apontando para o binário portátil.

   ```jsonc
   {
     "$schema": "https://opencode.ai/config.json",
     "mcp": {
       "thz-rex": {
         "type": "local",
         "enabled": true,
         "command": [
           "cmd",
           "/c",
           "%USERPROFILE%\\.gemini\\config\\plugins\\thz-rex\\bin\\thz-rex.exe",
           "mcp"
         ]
       }
     }
   }
   ```

   > Nota de portabilidade: usar apenas `%USERPROFILE%` (Windows) / `$HOME` (Linux/macOS) — nunca caminhos com nome de usuário hardcoded. No Linux/macOS, ajustar o comando para o caminho do binário instalado (ex.: `$HOME/.gemini/config/plugins/thz-rex/bin/thz-rex`).

2. **OpenCode invoca as 11 tools do THZ-REX diretamente durante tarefas delegadas**
   - Com o registro acima, o OpenCode enxerga o `thz-rex` como MCP server nativo e pode chamar `rex_triage`, `rex_hexdump`, `rex_disasm`, `rex_decompile`, `rex_xrefs`, `rex_strings`, `rex_imports`, `rex_emulate`, `rex_annotate`, `rex_session` e `rex_cfg` no mesmo fluxo da tarefa delegada, sem ponte manual.

3. **Configuração recomendada do EcoLLM OpenCode Overlay**
   - `archived: false` — mantém os chats delegados visíveis na UI/lista de sessões do OpenCode (facilita auditoria e continuidade).
   - Tiers de modelo sugeridos para balancear custo/latência:
     - `model_fast`: triagem rápida, hexdump/strings, perguntas curtas.
     - `model`: análise RE padrão (disasm + annotate + correlação).
     - `model_deep`: reconstrução multi-função, decompilação pesada, síntese de evidências.

4. **Automação no instalador**
   - `scripts/install.ps1` ganha o switch opcional `-RegisterOpenCode`, que lê/cria `%USERPROFILE%\.config\opencode\opencode.jsonc` preservando entradas `mcp` existentes e registrando/atualizando apenas `mcp.thz-rex`.

## Consequências
- O OpenCode passa a ser um executor de primeira classe para fluxos THZ-REX, com acesso direto às tools e ao `.rexdb`.
- A configuração é portátil (sem usuário hardcoded) e idempotente (reexecutar o instalador não destrói outros MCP servers).
- `archived: false` evita "chats invisíveis" e preserva trilha de auditoria das delegações.
