# THZ-REX — Extreme Reverse Engineering Suite for Antigravity

**THZ-REX** é uma suíte completa de engenharia reversa estática e emulação em memória para o **Antigravity**, inspirada em **Ghidra**, **Radare2/Rizin**, **Binary Ninja** e **IDA Free**, empacotada no padrão **EcoLLM+** (MCP Server + CLI + Skills + Rules + Hooks + Subagentes).

## Arquitetura em Camadas

- **Camada 0 (Embutida / Zero-Dependency Core):**
  - Parsers nativos em Python puro para **PE/PE32+**, **ELF (32/64 LE/BE)**, **Mach-O (32/64/Fat)**, **DEX/APK**, **JVM `.class`/`.jar`**, **Python `.pyc`**, **WebAssembly `.wasm`**, **Firmware/Raw blobs** (entropia + signature carving), **ZIP**, **AR (`.a`/`.lib`)**, **MSI/OLE2**, **NSIS**, **COFF `.obj`**.
  - Enriquecimento opcional quando instalados: `pefile`, `pyelftools`, `capstone`, `lief`.
- **Camada 1 (Análise Profunda):**
  - **Radare2 / Rizin** (`r2` / `rizin`): análise de funções, XREFs, CFG (exportado para Mermaid), disassembly e decompilação (`pdg`/`pdc`).
  - **Ghidra Headless** (`analyzeHeadless`): decompilação C de alta fidelidade, P-Code e recuperação de tipos/structs.
- **Camada 2 (Especialistas por Ecossistema):**
  - `ilspycmd` (`.NET/IL` -> C#), `jadx` (`APK/DEX` -> Java), `wasm-tools` (WASM), `binwalk` (firmware), `objdump`.
- **Emulação Segura em Memória:**
  - `Unicorn` (x86/x64/ARM/ARM64) com fallback para `r2 ESIL`. **Zero execução nativa de amostras no host.**

## Persistência `.rexdb` & Evidence Ledger

Cada amostra analisada é indexada pelo seu **SHA-256** em `~/.thz-rex/db/<sha256>.rexdb` (SQLite), armazenando:
- Metadados e triagem completa
- Símbolos renomeados, assinaturas, tipos/structs e comentários por `VA`/`RVA`/offset
- **Evidence Ledger**: toda descoberta ancorada em `sha256 + VA/offset + bytes/decompilação`
- Cache de saídas extensas (acessível sob demanda via `thz-rex raw <id>` ou `rex_session(action="raw")`)

## Instalação Portátil no Antigravity

No PowerShell (Windows):

```powershell
.\scripts\install.ps1
```

No Bash (Linux/macOS):

```bash
./scripts/install.sh
```

Consulte `docs/adr/0001-thz-rex-architecture.md` para o registro detalhado de decisões arquiteturais.
