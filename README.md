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

Consulte `docs/adr/0001-thz-rex-architecture.md`, `docs/adr/0002-rust-single-binary-v0.2.md` e `docs/adr/0003-ecollm-opencode-overlay-integration.md`.

## Integração com EcoLLM & OpenCode Overlay

O THZ-REX pode ser registrado como MCP server **dentro do OpenCode**, permitindo que o OpenCode invoque diretamente as 11 tools do THZ-REX durante tarefas delegadas.

1. **Snippet portátil `~/.config/opencode/opencode.jsonc`** (Windows: `%USERPROFILE%\.config\opencode\opencode.jsonc`):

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

> Schema correto: `mcp.<name>` diretamente sob `"mcp"` (sem chave intermediária `"servers"`). Use apenas `%USERPROFILE%` (nunca nome de usuário hardcoded).

2. **EcoLLM OpenCode Overlay — chats visíveis:** configure `archived: false` para que os chats delegados permaneçam visíveis na UI/lista de sessões do OpenCode (auditoria/continuidade). Ajuste os tiers de modelo conforme a tarefa: `model_fast` (triagem/hexdump), `model` (análise padrão), `model_deep` (reconstrução multi-função).

3. **Registro automático via instalador:**

```powershell
.\scripts\install.ps1 -RegisterOpenCode
```

O switch `-RegisterOpenCode` lê/cria `%USERPROFILE%\.config\opencode\opencode.jsonc` de forma segura, preserva entradas `mcp` existentes e registra/atualiza apenas `mcp.thz-rex`.
