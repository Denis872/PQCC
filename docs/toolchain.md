# Тулчейн разработки — состояние на 5 декабря 2026

Машина: Windows 10 (10.0.19045), AMD64, Windows PowerShell 5.1, Python 3.13.7, .NET 8 SDK, Visual Studio 2019 BuildTools (MSVC 14.29), Docker CLI 29.3.1 (демон не запущен), WSL недоступен (`E_ACCESSDENIED`).

## Что установлено и проверено

| Компонент | Версия / путь | Проверка |
|---|---|---|
| rustup | stable, `%USERPROFILE%\.cargo\bin\rustup.exe` | `rustup target list --installed` |
| rustc | 1.100.1 (2026-11-25), host `x86_64-pc-windows-msvc` | `rustc --version` |
| cargo | stable, `%USERPROFILE%\.cargo\bin\cargo.exe` | собирает cdylib |
| target | `wasm32-unknown-unknown` | собран тестовый `.wasm` (343 Б) |
| brotli (python) | `python -m pip show brotli` | сжатие q11 работает |
| MSVC | VS 2019 BuildTools + `vcvars64.bat` | `cl.exe`, `link.exe` находятся |

PATH обновлён установщиком rustup, но **новый процесс PowerShell нужен, чтобы `cargo` и `rustc` были видны без полного пути**. Если команда не находится — вызывайте `%USERPROFILE%\.cargo\bin\cargo.exe` напрямую.

Замер сжатого размера (без `cargo stylus`):

```powershell
cargo build --release --target wasm32-unknown-unknown
python -c "import brotli,pathlib; d=pathlib.Path('target/wasm32-unknown-unknown/release/NAME.wasm').read_bytes(); print(len(d), len(brotli.compress(d, quality=11)))"
```

Первое число — raw WASM, второе — brotli q11. Лимит Arbitrum Stylus для контракта — 24 КБ **сжатого** WASM (128 КБ raw), поэтому в отчёте фиксируются оба и сравнивается brotli.

## Что не установлено и почему

**`cargo-stylus` 0.10.10 локально не собирается.** Две независимые причины:

1. **Windows не поддерживается upstream.** `src/commands/debug_hook.rs` безусловно использует `std::os::unix::net::{UnixListener, UnixStream}` (хук отладчика через Unix-сокет, путь `/tmp/...`). В самом файле стоит комментарий: «Windows is not currently a target for stylusdb-based debugging». Сборка падает с `E0433: cannot find 'unix' in 'os'`.
2. **Транзитивная C-зависимость `aws-lc-sys`** (через `alloy` → `reqwest` → rustls) требует CMake, NASM и Perl. На машине их нет: `cmake`, `nasm`, `perl`, `go` не найдены, `winget` в неинтерактивной сессии не работает.

Первую причину можно закрыть патчем (ниже), вторую — только установкой трёх C-инструментов (~200 МБ) или переносом сборки на Linux.

### Патч debug_hook для Windows

Идея: весь Unix-код под `#[cfg(unix)]`, на остальных платформах — заглушка с тем же публичным API. Хук нужен только интерактивному отладчику, на проверку размера и деплой не влияет.

```rust
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
pub struct StylusDebuggerHook {
    socket_path: String,
    connection: Arc<Mutex<Option<UnixStream>>>,
}

#[cfg(not(unix))]
pub struct StylusDebuggerHook;

#[cfg(not(unix))]
impl StylusDebuggerHook {
    pub fn new() -> Result<Self> { Ok(Self) }
}

#[cfg(not(unix))]
impl DebuggerHook for StylusDebuggerHook {
    fn on_external_call(&self, _contract_address: &str) {}
    fn on_return_from_call(&self) {}
    fn on_execution_start(&self, _contracts: &[(String, String)]) {}
    fn on_contract_info(&self, _contract_address: &str, _is_solidity: bool) {}
}
```

Остальные `impl` (`DebuggerHook`, `Drop`, `send_command`, `listen_for_connection`) остаются как есть — они уже под `UnixStream` и тоже получают `#[cfg(unix)]`.

После патча Rust-часть компилируется, но сборка упирается в `aws-lc-sys` и падает на компиляции `jitterentropy-*.c` (нет CMake/NASM/Perl). Готовых Windows-бинарников `cargo-stylus` в релизах `stylus-sdk-rs` нет — только исходники.

## Три пути получить `cargo stylus check/deploy`

| Путь | Что нужно | Плюсы | Минусы |
|---|---|---|---|
| A. Linux-хост (VPS или второй ноутбук) | rustup + `cargo install cargo-stylus --locked` | Официальный путь, без патчей, Docker-сборки работают | Нужна машина и синхронизация репозитория |
| B. Доставить C-стек сюда | CMake + NASM + Strawberry Perl, затем `cargo install --path` с патчем | Всё локально | ~200 МБ, патч upstream-кода, хрупко |
| C. GitHub Actions, `ubuntu-latest` | workflow: rustup + cargo-stylus + деплой на Sepolia через секреты | Воспроизводимо, ничего не ставить, артефакты в логах | Нужен репозиторий и RPC-секрет |

Для спайка путь C выглядит лучшим: он же понадобится для аудита и CI-гейта 22 КБ, и не привязывает проект к Windows-окружению. Путь B имеет смысл, только если хочется мерить газ без внешних сервисов.

## Что понадобится дальше (не установлено намеренно)

- **Foundry** (`forge`, `cast`, `anvil`) — для Solidity-vault; ставится через `foundryup`, требует Git Bash на Windows.
- **RPC Arbitrum Sepolia и ключ деплоя** — без них шаг «газ на verify» невыполним ни локально, ни в CI.
- **Node.js LTS** — для кошелька-подписанта и headless-тестов UI (в этой сессии headless-браузер недоступен: Chrome падает на named pipes в песочнице).

## Ограничения этой среды, которые не лечатся установкой

- Headless-скриншоты сайта не снимаются: Chrome/Edge не могут открыть mojo-каналы (named pipes) в песочнице. Проверка вёрстки — структурная (валидатор HTML/CSS) плюс просмотр в браузере пользователем.
- `winget` не работает неинтерактивно: установка только через прямые загрузки.
