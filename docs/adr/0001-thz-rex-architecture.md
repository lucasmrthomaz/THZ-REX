# ADR-0001: Arquitetura da Suíte THZ-REX para Antigravity

- **Status:** Aceito
- **Data:** 2026-12-10
- **Contexto:** Necessidade de um plugin Antigravity completo para engenharia reversa profunda, multi-formato e de alta precisão, inspirado em Ghidra, Radare2, Binary Ninja e IDA Free, seguindo o padrão de empacotamento e economia de contexto do EcoLLM.

## Decisões Arquiteturais

1. **Suíte Independente e Completa**
   - O THZ-REX é implementado como plugin independente (`thz-rex`) com MCP Server próprio (`thz-rex-mcp`), CLI (`thz-rex`), Skills modulares, Rules, Guardrail Hook e Subagentes especializados.

2. **Núcleo Python Híbrido em Camadas com Auto-Detecção**
   - **Camada 0 (Stdlib + bibliotecas Python opcionais):** garante funcionamento imediato sem dependências externas obrigatórias (`pefile`, `pyelftools`, `capstone`, `lief` aceleram e enriquecem quando disponíveis).
   - **Camada 1 (Ghidra Headless + Radare2/Rizin):** fornece decompilação C, XREFs, CFG e análise estrutural profunda.
   - **Camada 2 (Especialistas):** `ilspycmd`, `jadx`, `wasm-tools`, `binwalk`, `objdump`.
   - O comando/tool `rex_doctor` reporta o estado real de cada camada e orienta a instalação de backends ausentes.

3. **Fronteira de Segurança: Estática Profunda + Emulação em Memória**
   - O THZ-REX **nunca executa binários sob análise nativamente no host**.
   - Emulação é restrita à memória controlada (`Unicorn` ou `r2 ESIL`) com limite estrito de instruções (`max_steps`).
   - Um hook `PreToolUse` (`thz-rex-hook`) bloqueia execução acidental de amostras registradas via `run_command`.

4. **Format Adapters Plugáveis (4 Famílias na v1)**
   - **Família 1 (Nativos):** PE/PE32+, ELF (32/64 LE/BE), Mach-O (32/64/Fat).
   - **Família 2 (Bytecodes Gerenciados):** `.NET/IL`, `JVM` (`.class`/`.jar`), `Android` (`APK`/`DEX`), `Python` (`.pyc`), `WASM`.
   - **Família 3 (Firmware/Raw/Embedded):** blobs raw, entropia por janela, signature carving.
   - **Família 4 (Pacotes/Arquivos Compostos):** `ZIP`, `AR` (`.a`/`.lib`), `MSI`/`OLE2`, `NSIS`, COFF `.obj` (com proteções contra zip-slip/zip-bomb).

5. **Persistência `.rexdb` (SQLite por SHA-256) e Evidence Ledger**
   - Cada amostra possui um banco SQLite próprio indexado por `SHA-256` em `$THZ_REX_HOME` ou `~/.thz-rex/db/`.
   - Todas as afirmações de engenharia reversa são ancoradas no **Evidence Ledger** (`claim`, `address`, `file_offset`, `byte_excerpt`, `engine`, `confidence`).
   - Respostas extensas são paginadas e armazenadas em cache local (`raw_id`) para manter o consumo de tokens enxuto (compatível com EcoLLM).

6. **Portabilidade Total**
   - Todos os scripts, shims (`.cmd`) e `mcp_config.json` utilizam exclusivamente caminhos dinâmicos (`%USERPROFILE%`, `$env:USERPROFILE`, `$HOME`, `%~dp0`, `Path.home()`), sem caminhos hardcoded específicos de usuário.

## Consequências
- Funciona imediatamente em qualquer máquina Windows/Linux/macOS com Python 3.10+, escalando progressivamente conforme Ghidra, R2/Rizin, jadx, ilspycmd e bibliotecas Python nativas estejam disponíveis.
- Todo conhecimento adquirido (renomeações, tipos, structs, comentários, evidências) sobrevive entre sessões e pode ser exportado para Markdown, Mermaid, Headers C, JSON e SARIF.
