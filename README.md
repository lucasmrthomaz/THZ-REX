# THZ-REX — Extreme Reverse Engineering Suite for Antigravity (`v0.2.0`)

**THZ-REX** é uma suíte completa de engenharia reversa estática e emulação ESIL para o **Antigravity**, inspirada em **Ghidra**, **Radare2/Rizin**, **Binary Ninja** e **IDA Free**, compilada em **Pure Rust** como um **binário único estático (`thz-rex.exe`)** — **zero dependência de Python** para o usuário final e startup `< 10 ms`.

## Arquitetura em Camadas

- **Camada 0 (Embutida no `thz-rex.exe`):**
  - `goblin` + parsers nativos Rust para **PE/PE32+**, **ELF (32/64 LE/BE)**, **Mach-O (32/64/Fat)**, **DEX/APK**, **JVM `.class`/`.jar`**, **Python `.pyc`**, **WebAssembly `.wasm`**, **Firmware/Raw blobs** (entropia + signature carving), **ZIP**, **AR (`.a`/`.lib`)**, **MSI/OLE2**, **NSIS**, **COFF `.obj`**.
  - `iced-x86` para disassembly nativo x86/x64 de alta velocidade.
  - `rex_hexdump` para leitura crua de bytes (`file_offset` ou `VA` com tradução automática `VA -> offset` em PE/ELF).
- **Camada 1 (Análise Profunda — provisionada via AIO):**
  - **Rizin / Radare2**: análise de funções, XREFs, CFG (exportado para Mermaid), disassembly multi-arch, decompilação (`pdg`/`pdc`) e emulação ESIL segura em memória.
  - **Ghidra Headless**: decompilação C de alta fidelidade, P-Code e recuperação de tipos/structs.
- **Camada 2 (Especialistas por Ecossistema — provisionada via AIO):**
  - `ilspycmd` (`.NET/IL` → C#), `jadx` (`APK/DEX` → Java), `wasm-tools` (WASM), `binwalk`, `objdump`.

## Instalação All-in-One (AIO)

No Windows (PowerShell):

```powershell
# Compila o binário único Rust + instala o plugin + baixa backends RE portáteis (core: rizin, jadx, wasm-tools, ilspycmd)
.\scripts\install.ps1 -SetupBackends

# Ou perfil completo (inclui Ghidra Headless + JDK 21 portátil se Java não estiver instalado):
.\scripts\install.ps1 -SetupBackends -BackendProfile full
```

No Linux / macOS:

```bash
./scripts/install.sh --setup-backends --profile core
```

Os backends são baixados de forma isolada e portável em `~/.thz-rex/tools/` (`%USERPROFILE%\.thz-rex\tools\`), sem alterar o sistema global do usuário.

Consulte `docs/adr/0001-thz-rex-architecture.md`, `docs/adr/0002-rust-single-binary-v0.2.md`, `docs/adr/0003-ecollm-opencode-overlay-integration.md` (substituída) e `docs/adr/0004-ecollm-v0.2-alignment-init-e2e.md`.

## Auto-instalação (`thz-rex init`), `doctor --e2e` e Economia de Tokens

Seguindo o padrão do **EcoLLM v0.2**, o próprio binário `thz-rex` embute o bundle completo do plugin (`plugin.json`, `rules/`, `agents/`, `skills/`, `assets/`) e gera `hooks.json` e `mcp_config.json` portáveis por sistema operacional (usando `%USERPROFILE%` no Windows e `$HOME` em Unix, sem caminhos hardcoded):

```powershell
# Instala/atualiza o plugin em %USERPROFILE%\.gemini\config\plugins\thz-rex
.\target\release\thz-rex.exe init

# Validação ponta a ponta read-only (Layer 0, hexdump, .rexdb/raw_id e guardrail PreToolUse)
.\target\release\thz-rex.exe doctor --e2e
```

As tools MCP operam com orçamentos enxutos por padrão (`strings_limit = 50`, paginação limitada a `200` itens e `rex_export` truncado em `4000` chars com cache completo recuperável via `rex_session(action="raw", raw_id=...)`). Para tarefas pesadas, delegue aos subagentes nativos `rex-triager` e `rex-decompiler`, mantendo o `.rexdb` sincronizado via `rex_annotate`.
