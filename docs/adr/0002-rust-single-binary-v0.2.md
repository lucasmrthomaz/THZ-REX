# ADR-0002: Migração para Binário Único em Rust (`v0.2.0`), `rex_hexdump` e Provisionamento AIO

- **Status:** Aceito
- **Data:** 2026-12-10
- **Contexto:** Na v0.1.0, o THZ-REX dependia de Python + `.venv` no host, adicionando latência de inicialização no hook `PreToolUse` e no servidor MCP, além de exigir Python instalado na máquina do usuário. Adicionalmente, durante o Lab 01 (engenharia reversa às cegas de `target_lab01.exe`), identificou-se a ausência de leitura crua paginada de bytes (`VA` / `file_offset`), forçando leitura indireta de `.rdata` via disassembler.

## Decisões Arquiteturais

1. **Núcleo Compilado em Pure Rust (`bin/thz-rex.exe`)**
   - Substitui integralmente o pacote Python por um único executável nativo estático compilado com `cargo build --release` (LTO + strip).
   - **Zero dependência de Python** para o usuário final; startup `< 10 ms` para o hook `PreToolUse` e MCP stdio.
   - Crates principais: `goblin` (PE/ELF/Mach-O/AR), `iced-x86` (disassembly nativo x86/x64), `rusqlite` (`bundled`, SQLite embutido), `zip`, `sha2`, `sha1`, `md-5`, `serde`/`serde_json`, `clap`.

2. **Nova Tool MCP nº 11: `rex_hexdump`**
   - Leitura crua paginada de bytes por `file_offset` **ou** `va` (com tradução automática `VA -> file_offset` via tabela de seções PE/ELF).
   - Retorna `raw_hex`, `ascii` e `hexdump` clássico (16 bytes/linha) para inspeção determinística de tabelas, chaves e blobs em `.rdata`/`.data`.

3. **Provisionador AIO de Backends (`scripts/setup-backends.ps1` / `scripts/setup-backends.sh`)**
   - Baixa e extrai automaticamente os releases oficiais dos descompiladores/ferramentas para `~/.thz-rex/tools/` (`$env:USERPROFILE\.thz-rex\tools\` no Windows).
   - Perfis `core` (`rizin`, `jadx`, `wasm-tools`, `ilspycmd`) e `full` (`core` + `ghidra` + `jdk` portátil quando ausente).
   - `thz-rex doctor` e os engines priorizam `~/.thz-rex/tools/` antes de `PATH` e `scoop`, tornando o plugin verdadeiramente **All-in-One (AIO)**.

## Consequências
- Distribuição simplificada em um único binário nativo sem `.venv` nem shims `.cmd`.
- Compatibilidade total com o schema `.rexdb` da v0.1.0.
