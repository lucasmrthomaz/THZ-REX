# ADR-0004: Alinhamento ao EcoLLM v0.2 — Auto-instalação, `doctor --e2e`, Tokens e Testes E2E Reais

- **Status:** Aceito
- **Data:** 2026-12-28
- **Substitui:** [ADR-0003](0003-ecollm-opencode-overlay-integration.md)

## Contexto

No EcoLLM `v0.2.0-alpha.1` (ADRs 0004 e 0006), o projeto descontinuou o OpenCode Overlay (`opencode_run`), consolidou a instalação via binário único embutindo o bundle do plugin (`init`), adicionou verificação ponta a ponta read-only (`doctor --e2e`), adotou orçamentos de saída mais enxutos (`aggressive`) e exigiu testes E2E reais sem mocks enganosos.

O THZ-REX ainda mantinha referências ao OpenCode Overlay em `plugin/rules/AGENTS.md`, `README.md` e `scripts/install.ps1`, instalava o plugin via cópia manual em scripts, não possuía `doctor --e2e` e havia perdido a pasta `tests/` na migração para Rust v0.2.

## Decisões

1. **Delegação nativa via subagentes Antigravity (`rex-triager` e `rex-decompiler`)**
   - Remover instruções de delegação para `opencode_run` em `plugin/rules/AGENTS.md` e a seção de OpenCode Overlay no `README.md`.
   - Utilizar subagentes nativos do Antigravity (`rex-triager`, `rex-decompiler`), mantendo o `.rexdb` sincronizado via `rex_annotate`.

2. **Auto-instalação embutida (`thz-rex init`)**
   - Embutir os arquivos estáticos de `plugin/` no binário Rust (`include_str!`) em `src/init.rs`.
   - Gerar `hooks.json` e `mcp_config.json` portáveis específicos por sistema operacional (usando `%USERPROFILE%` no Windows e `$HOME` em Unix, sem caminhos hardcoded).
   - Transformar `scripts/install.ps1` e `scripts/install.sh` em wrappers finos que compilam `cargo build --release`, executam `thz-rex init`, opcionalmente provisionam backends e rodam `thz-rex doctor --e2e`.

3. **Verificação read-only `doctor --e2e`**
   - Adicionar `thz-rex doctor --e2e` (e parâmetro `e2e: true` na tool MCP `rex_doctor`) executando checagens reais isoladas em diretório temporário:
     - Triagem Layer 0 em cabeçalho ELF64 sintético mínimo;
     - `rex_hexdump` validando magic bytes `7f454c46`;
     - Round-trip real de `RexDatabase` (Evidence Ledger + cache `raw_id`);
     - Validação do guardrail `PreToolUse` (bloqueio de execução direta de binário e permissão de comando seguro).

4. **Orçamentos de tokens mais enxutos nas tools MCP**
   - Limite máximo de `paginate_items` reduzido de `500` para `200`.
   - `strings_limit` padrão em `rex_triage` e CLI reduzido de `100` para `50` (override explícito preservado).
   - Cap padrão de `rex_export` via `truncate_text` reduzido de `8000` para `4000` caracteres (conteúdo completo preservado no cache `raw_id`).

5. **Suíte de testes E2E reais (`tests/e2e_real.rs`)**
   - Restaurar cobertura de integração executando o binário compilado (`CARGO_BIN_EXE_thz-rex`) contra fixtures binárias reais em `tempfile::TempDir`, cobrindo `doctor --e2e`, `init`, `triage`/`hexdump`/`diff`, `hook pre-tool` e round-trip JSON-RPC 2.0 via `thz-rex mcp`.

## Consequências

- Instalação mais simples e determinística em Windows, Linux e macOS a partir de um único executável.
- Menor consumo de tokens por padrão nas respostas MCP, alinhado ao perfil `aggressive` do EcoLLM v0.2.
- Regressões em CLI, MCP, `.rexdb` e guardrails passam a ser detectadas por testes E2E reais.
