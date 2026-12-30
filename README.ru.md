<p align="center">
  <img src="assets/banner.svg" alt="Vendor Kernel Runtime Entry — шапка: лестница доказательств от заблокированной цепочки загрузки до версионированной библиотеки модулей" width="100%">
</p>

<p align="center">
  <a href="https://github.com/kosoymiki/vendor-kernel-runtime-entry/releases/latest"><img alt="release" src="https://img.shields.io/github/v/release/kosoymiki/vendor-kernel-runtime-entry?style=flat-square&color=22d3ee&label=release"></a>
  <a href="https://github.com/kosoymiki/vendor-kernel-runtime-entry/actions/workflows/static.yml"><img alt="ci" src="https://img.shields.io/github/actions/workflow/status/kosoymiki/vendor-kernel-runtime-entry/static.yml?style=flat-square&label=ci"></a>
  <img alt="license" src="https://img.shields.io/badge/license-GPL--2.0--only-a78bfa?style=flat-square">
  <img alt="platform" src="https://img.shields.io/badge/platform-Android%2016%20%C2%B7%20arm64-60a5fa?style=flat-square">
  <img alt="kernel" src="https://img.shields.io/badge/kernel-5.10.236%20vendor-34d399?style=flat-square">
  <img alt="status" src="https://img.shields.io/badge/status-active%20development-fbbf24?style=flat-square">
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <b>Русский</b> ·
  <a href="docs/ADAPTING.ru.md">Адаптация</a> ·
  <a href="docs/ENTRYPOINTS.ru.md">Матрица входа</a> ·
  <a href="docs/MGLRU.ru.md">MGLRU</a> ·
  <a href="docs/CVE-PATCHING.ru.md">CVE-патчи</a>
</p>

---

# Runtime Entry для вендорского ядра Linux

## Почему это не нейрослоп

<p align="center">
  <img src="assets/advantages.svg" alt="Шесть свойств, подтверждённых гейтами: измерено, а не рассказано; воспроизводимые артефакты; документация под машинной проверкой; графика генерируется; ограниченная область поражения; CI на чистом клоне" width="100%">
</p>

Текст в этом репозитории может быть написан с помощью ИИ. Числа — нет: каждая
версия, каждый хеш, каждый счётчик и каждая схема читаются из
[`versions.json`](versions.json) генератором и перепроверяются на каждом пуше.

- **Ничего не утверждается без лога.** Каждый модуль поставляется с QEMU-гейтом,
  который произвёл его числа; неизмеренная стадия помечена как *planned* и
  никогда — как «сделано».
- **Хеши воспроизводимы.** `vmscan_hook.ko` 1.2.0 собран дважды из одного
  профиля и дал один sha256 — пин в `versions.json` это и есть та байтовая
  строка, а не копия скроллбека терминала.
- **Документация под машинной проверкой.** `tools/check_versions.py` падает на
  устаревшем хеше, расхождении версий, отсутствующей RU/EN-паре, правленном
  руками SVG, маркере отложенной работы и устаревшем `module.prop` в пакете.
- **Графика рендерится.** Все одиннадцать SVG выходят из `tools/make_assets.py`;
  гейт сравнивает перегенерированные байты и не принимает рисунок руками.
- **Область применения ограничена и описана.** CFI-мост отключает проверки для
  одного модуля, откат — это перезагрузка, а ftrace/livepatch/kexec перечислены
  как **закрытые**, а не подделаны.
- **Чистый клон проходит тот же гейт.** `.github/workflows/static.yml` гоняет
  статический гейт без `dist/`, без сети и без кэша.

Если какой-то абзац написала вспомогательная модель, этот абзац всё равно прошёл
через гейт. Запустите `python3 tools/check_versions.py && bash tests/static_checks.sh`
и проверьте сами.

> ## 🚧 Активная разработка
>
> **Это живая библиотека, а не замороженный снимок.** Библиотека модулей,
> per-target builder и методика адаптации пополняются **регулярно**: новые
> бэкпортированные модули, новые механизмы входа, новые профили устройств и
> новые evidence появляются по мере того, как проходят QEMU-гейты. Интерфейсы,
> оффсеты и упаковка модулей могут меняться между минорными версиями.
>
> Каждое утверждение в репозитории привязано к воспроизводимому логу. Если
> стадия ещё не измерена — она помечена как *planned* или *in progress*, но
> никогда как «сделано».

---

## Содержание

- [Что это](#что-это)
- [Почему это не нейрослоп](#почему-это-не-нейрослоп)
- [Почему это работает](#почему-это-работает)
- [Архитектура](#архитектура)
- [Матрица точек входа](#матрица-точек-входа)
- [Библиотека модулей](#библиотека-модулей)
- [Быстрый старт](#быстрый-старт)
- [Адаптация под своё устройство](#адаптация-под-своё-устройство)
- [Evidence](#evidence)
- [Пайплайн релиза](#пайплайн-релиза)
- [Дорожная карта](#дорожная-карта)
- [Версии](#версии)
- [Документация](#документация)
- [Модель безопасности и границы](#модель-безопасности-и-границы)
- [Структура репозитория](#структура-репозитория)
- [Участие](#участие)
- [Источники ресерча](#источники-ресерча)
- [Лицензия](#лицензия)

## Что это

**Runtime-вход** для замороженных вендорских ядер Android плюс **растущая
библиотека модулей**, построенных на нём.

Возможность ядра — это compile-time переключатель. Если вендор собрал
`CONFIG_KEXEC=n`, `CONFIG_DEVMEM=n`, без `LIVEPATCH` и `FUNCTION_TRACER`, а
загрузчик заблокирован — штатного способа добавить функциональность ядра в
рантайме нет. Единственная дверь, которую вендоры обычно оставляют открытой —
**загружаемые модули**.

Репозиторий проходит через эту дверь, доказывает, что за ней можно делать, и
упаковывает результат для **KernelSU / ReSukiSU** на **Realme GT3 (RMX3709)** с
вендорским ядром `5.10.236-android12-9-o-g27a48ef6c082`
(`CFI_CLANG=y`, `LTO_CLANG=y`, SCS/BTI/PAC, strict W^X).

Это **референсная реализация + per-target builder**, а не универсальный бинарь.
Метод описан пошагово, чтобы под него можно было адаптировать другое
заблокированное ядро — см. [Адаптация](#адаптация-под-своё-устройство).

## Почему это работает

Между «файлом `.ko`» и «кодом, который реально исполняется» стоят пять проблем:

1. **`vermagic` и `.modinfo`** должны точно совпадать с работающим ядром.
2. **`__versions` / CRC** — вендорское ядро собрано с `MODVERSIONS`, поэтому
   каждому импортируемому символу нужен реальный CRC из *его* `Image`, а не из
   публичного дерева.
3. **Раскладка `struct module`** — `init`/`exit` релоцируются по вендорским
   оффсетам (`0x190` / `0x3c0` на референсе), а не по upstream 5.10.
4. **CFI** — `cfi_init()` проверяет CFI-таблицы модуля ещё до вызова
   `init_module`. Модуль, собранный clang 21 без LTO, не может случайно
   удовлетворить ядро clang 12 с LTO.
5. **`SHN_XINDEX`** — `ld.lld` выдаёт индекс таблицы символов, который
   вендорский загрузчик не принимает, пока не исправлен индекс в section header.

CFI-мост — самая интересная часть. `__cfi_check` немедленно возвращает,
`__cfi_jt_init_module` / `__cfi_jt_cleanup_module` указывают на
`bti c; b init_module`, а раскладка `.ref.text`/`.ref.data` совпадает с тем, что
обходит `cfi_init()` (`kernel/module.c:4530-4545`). Мост **не** отключает CFI
глобально — он отключает проверки **для этого модуля**. Значит, код модуля по
построению является доверенным, и репозиторий именно так к нему и относится.

## Архитектура

<p align="center">
  <img src="assets/architecture.svg" alt="Слои: boot chain, совместимость загрузчика, CFI-мост, runtime-вход, библиотека модулей" width="100%">
</p>

Ничего выше моста не является kernel-wide. Загрузчик принимает один чужой
модуль; мост делает этот модуль вызываемым; механизмы входа
(kprobe/kretprobe, text patch, трамплин, raw payload, procfs/sysfs) делают
работу; библиотека модулей это упаковывает.

## Матрица точек входа

<p align="center">
  <img src="assets/entry-matrix.svg" alt="Матрица точек входа: доказано, только observe, закрыто" width="100%">
</p>

| механизм | требует | статус | что даёт |
|---|---|---|---|
| LKM + CFI bridge | `MODULES=y`, unsigned разрешены | **доказано** | init/exit и callbacks модуля |
| kprobe / kretprobe | `KPROBES=y` | **доказано** | резолв неэкспортируемых символов, правка аргументов |
| text patch | патчер + W^X | **доказано (QEMU, 1 CPU)** | замена живой функции + restore |
| трамплин | патчер + `module_alloc` | **доказано (QEMU, 1 CPU)** | замена тела функции целиком |
| raw payload | `module_alloc`, `set_memory_x` | **доказано** | исполнение доверенного AArch64 |
| kallsyms через kprobe | `KPROBES`, kallsyms | **доказано** | резолв неэкспортируемых символов |
| procfs / sysfs | `proc_create` | **доказано** | статус и управление |
| kretprobe return override | `KPROBES=y` | **доказано** | entry хранит аргументы, return-handler правит `x0` (LSM allowlist) |
| CFI jump-table stub | `CONFIG_CFI_CLANG` | **доказано** | указатели на kernel-callback идут через `<fn>.cfi_jt` |
| SMP stress gate (4 vCPU) | QEMU MTTCG | **доказано** | форк-стрессор mmap/open/sched + скан crash-сигнатур |
| LSM allowlist (comm-scoped) | kretprobe + `d_path` | экспериментально | инертен без цели; control-файл exempt |
| BPF | `BPF_SYSCALL/EVENTS/JIT` | только observe | tracing, ограничения верификатора |
| ftrace / livepatch / kexec / devmem | их конфиги | **закрыто** | отсутствуют в вендорском конфиге |

Подробности, включая то, чего text patch **не** доказывает:
[`docs/ENTRYPOINTS.ru.md`](docs/ENTRYPOINTS.ru.md) ([EN](docs/ENTRYPOINTS.md)).

## Библиотека модулей

<p align="center">
  <img src="assets/library.svg" alt="Библиотека модулей: 20 версионированных модулей (observability, probe, глубокие точки входа 7.4)" width="100%">
</p>

| модуль | версия | статус | что доказывает | evidence |
|---|---|---|---|---|
| [`kpaniclog`](modules/kpaniclog/) | 1.0.0 | экспериментальный | kmsg_dump-перехват паники/oops в заранее закреплённые блоки (writetest-guard снимает цель на EIO) | `QEMU probe+SMP PASS · device reload PASS` · `f98ddf6b…` |
| [`kbootstrap`](kernel/) | 1.0.1 | stable probe | CFI-мост, резолв kallsyms, raw payload, `/proc` | ``payload_result=42` · `bti jc` pad (hardware-proven)` · `5ee2d4c7…` |
| [`kpatch`](modules/kpatch/) | 1.0.4 | probe | save → `aarch64_insn_patch_text_nosync` → проверка → restore; SMP-патч отклоняется по умолчанию | ``getpid 114 → 0 → 118` · SMP guard EPERM` · `2e6acd58…` |
| [`vma_track`](modules/vma_track/) | 1.0.1 | observability | kprobe на `do_mmap`/`do_munmap`/`__do_munmap`/`exit_mmap`: точные счётчики жизненного цикла VMA | `hooks 1/1/1/1 · device `do_mmap=3390`` · `f2f36b5f…` |
| [`alloc_tag`](modules/alloc_tag/) | 1.1.0 | observability | runtime-порт семантики 7.4 alloc_tag: per-callsite LR-теги, per-cpu {bytes,calls}, page->tag ссылки; add по успеху, sub по сохранённой ссылке | `QEMU gate PASS live 999424→9392128→1871872 frees=1900` · `0a8884a3…` |
| [`memcg_track`](modules/memcg_track/) | 1.0.1 | observability | счётчики charge-пути memcg (4 хука resolved, включая uncharge) | `device 4 hooks reg=1 · hits 66174→79749` · `01564fb7…` |
| [`sched_track`](modules/sched_track/) | 1.0.1 | observability | счётчики `finish_task_switch`/`__schedule`; `prev` = x0; baseline для sched_ext | `device `finish_switch=10626` · prev=x0` · `5ef74434…` |
| [`lsm_track`](modules/lsm_track/) | 1.0.1 | observability | счётчики `security_*` и `selinux_*` (file_open, inode_permission) | `device `file_open=486 inode_permission=15399`` · `36d8d890…` |
| [`tcp_track`](modules/tcp_track/) | 1.0.1 | observability | счётчики `tcp_v4_connect`, `inet_csk_accept`, `tcp_v4_do_rcv`; `tcp_md5_hash` отсутствует (честно) | `device `connects=1 accepts=1 rcvs 2→27` · md5 absent` · `5d65e203…` |
| [`iouring_track`](modules/iouring_track/) | 1.0.1 | observability | счётчики `__arm64_sys_io_uring_enter/setup`; аргументы из user pt_regs | `hooks 1/1 · 0 hits (no users)` · `bf72def5…` |
| [`syscall_track`](modules/syscall_track/) | 1.1.0 | observability | инвентарь 31 syscall + trampoline-диспетчер el0_svc_common со своими обработчиками 7.4 cachestat(451)/mseal(462)/epoll_pwait2(441) | `dispatch gate PASS (3 обработчика, fallback -ENOSYS)` · `9a122cfd…` |
| [`vma_wrap`](modules/vma_wrap/) | 1.1.0 | deep entry | реестр жизненного цикла 7.4 `mm/vma.c`: per-mm shadow-интервалы с merge/split/trim/modify на mmap/munmap/mprotect/mremap/brk/exit + shadow-кольцо do_mmap | `lifecycle gate PASS (mergeL=1 splits=37 mremaps=1)` · `12dcf37c…` |
| [`damon_ctl`](modules/damon_ctl/) | 1.1.0 | deep entry | `/proc/damon_ctl` управляет всеми 21 sysfs-параметром damon_reclaim (15 rw + 6 ro readback) через `filp_open`/`kernel_write` | `device params=21 rw=15 ro=6 · writes_ok=6 reads_ok=2` · `397a3373…` |
| [`landlock_mod`](modules/landlock_mod/) | 1.1.0 | deep entry | runtime-порт Landlock: собственные rulesets/domains, restrict-слои (пересечение уровней) на file-open kretprobe; legacy allowlist сохранён | `QEMU gate PASS (allowed+denied+ctrl)` · `23de75f0…` |
| [`sched_policy`](modules/sched_policy/) | 1.1.0 | deep entry | слой ops-решений sched_ext: select_cpu/enqueue/dispatch по comm-префиксным правилам {nice,cpu}; nice через workqueue | `probe+SMP PASS · applies считаются` · `29938c44…` |
| [`cachestat_mod`](modules/cachestat_mod/) | 1.1.0 | deep entry | полный порт 7.4 `filemap_cachestat` + `cs_xas_get_order` + `workingset_test_recent`; hugetlbfs `-EOPNOTSUPP` | `QEMU nr_cache=4096 nr_dirty=1 nr_evicted=4096 · pin/unpin` · `fe558104…` |
| [`scprobe`](modules/scprobe/) | 1.0.0 | probe | offset-проба `scan_control` (6 строк в dmesg), offset 0x2b/0x2c | `6-line offset probe · offsets 0x2b/0x2c` · `045b4e59…` |
| [`mglru_probe`](modules/mglru/) | 1.1.0 | экспериментальный | kprobe reclaim-path + режимы политики 0-5 (масштаб `nr[]`, generation-aware, priority 0x2b) | `modes gate PASS: 61→30 · 220→110 · 69→103 · prio mode` · `d42972f8…` |
| [`vmscan_hook`](modules/vmscan_hook/) | 1.5.1 | экспериментальный | кастомный `shrink_lruvec`, 4-списковая сортировка, entry-хук `shrink_node_memcgs`; SMP-guard `allow_patch=0` | ``calls=89 scans=18903 moved=9374640` · SMP guard` · `255771ed…` |
| [`ktramp`](modules/ktramp/) | 1.6.0 | экспериментальный | Stage K/L/M/N MGLRU parity (режим 4: семантические часы lru_gen 7.4) + `allow_patch` opt-in + SMP-guard | `Stage N: sem=1,3,32,0,0 seqmax=6 seqmin=3/3 · gates PASS` · `c9ebea26…` |
| [`tcp_md5`](modules/tcp_md5/) | 1.1.0 | deep entry | собственный бэкпорт RFC 2385 TCP MD5SIG + RFC 5925/5926 TCP-AO для IPv4+IPv6 при `CONFIG_TCP_MD5SIG=n`: свои MD5/SHA-1/SHA-256/HMAC/AES-128-CMAC, 11 stop_machine-трамплинов, проверка LOCAL_IN v4/v6, KDF RFC 5926 | `qemu 17/17 PASS · device fails=0 · tx_signed=65 ao_ok=82 v6_signed=22` · `901c4835…` |
| [`ntsync`](modules/ntsync/) | 1.0.0 | deep entry | runtime-порт ntsync 7.4: miscdevice /dev/ntsync, anon-объекты sem/mutex/event, wait_any/wait_all, все 14 ioctl | `QEMU gate PASS (sem/event/timeout)` · `186682b3…` |

Смысл проекта — именно библиотека: каждый модуль собирается из этого дерева
одним builder'ом, проходит QEMU-гейт и поставляется вместе со своим evidence.
Новые бэкпорты (vmscan, workingset, folio) добавляются по мере прохождения
гейтов.

<p align="center">
  <img src="assets/vmscan-hook.svg" alt="Механизм vmscan_hook: вход через text patch, штатные сканеры списков, ротация молодых страниц, управление через procfs" width="100%">
</p>

## Быстрый старт

**Только референсная цель** (RMX3709 / 5.10.236). Чужой `.ko` не загрузится, а
попытка его протолкнуть — это способ окирпичить устройство.

```sh
# KernelSU / ReSukiSU
ksud module install module.zip
# reboot, затем:
cat /proc/kbootstrap
```

<p align="center">
  <img src="assets/module-package.svg" alt="Путь установки module.zip на устройстве с KernelSU: install, boot, verify, observe, откат перезагрузкой" width="100%">
</p>


Сборка из исходников:

```sh
git clone https://github.com/kosoymiki/vendor-kernel-runtime-entry.git
cd vendor-kernel-runtime-entry

# базовый модуль
KB_MODULE_SRC=$PWD/kernel KB_MODNAME=kbootstrap \
  tools/adapt_kernel.sh --profile profiles/rmx3709-5.10.236/profile.env

# probe-модули
KB_MODULE_SRC=$PWD/modules/ktramp KB_MODNAME=ktramp \
  tools/adapt_kernel.sh --profile profiles/rmx3709-5.10.236/profile.env

# the unified growing base (every module in one KernelSU package)
bash tools/build_unified_module.sh
```

Каждая сборка прогоняет ELF/ABI/CRC-гейты и печатает `PASS` по артефакту:

```
ktramp.ko   entries=5  imports=4  crc_bad=0  not_exported=0
OK ktramp: this_module=000400 init=0000000000000190 exit=00000000000003c0
sha256 c9ebea2683238227c36db5858531ee5a1908ca3da5c83ccc55988e2effdeae18
```

## Адаптация под своё устройство

Нужны четыре входа: `Image` цели, её `kallsyms`, один вендорский `.ko` для формы
ABI и конфиг цели. Builder отказывается угадывать.

```sh
tools/collect_target.sh target/
# заполнить profiles/my-device/profile.env: четыре входа + оффсеты
tools/adapt_kernel.sh --profile profiles/my-device/profile.env --qemu
```

Полная цепочка — распаковка boot image, kallsyms, генерация CRC, оффсеты
`struct module`, определение CFI, QEMU-гейт, упаковка KernelSU, разбор ошибок —
в [`docs/ADAPTING.ru.md`](docs/ADAPTING.ru.md) ([EN](docs/ADAPTING.md)).
Каждый шаг описан вместе с причиной и режимами отказа.

## Evidence

<p align="center">
  <img src="assets/evidence.svg" alt="Сокращённый serial-лог QEMU для трамплина" width="100%">
</p>

| артефакт | sha256 | гейт |
|---|---|---|
| `kpaniclog.ko` | `f98ddf6bf12708b109cb25ad30b0e9e1f2b877c810e709f7bbc1ede80b6f2762` | `tests/qemu_probe_gate.sh` |
| `kbootstrap.ko` | `5ee2d4c7f5f26072fe500706ac32ddee811e5fd5fd06c7edc82d04903bafca02` | `tests/qemu_payload_gate.sh` |
| `kpatch.ko` | `2e6acd5809e0b8c595389b9132ce5cdfc6b85bb345f64befef1ad527ff8aa723` | `tests/qemu_probe_gate.sh` |
| `vma_track.ko` | `f2f36b5f16dde381423a5cabc94276339b38973a389d6b5dfbfdf78af53e59d4` | `tests/qemu_probe_gate.sh` |
| `alloc_tag.ko` | `0a8884a32843d5813299127d7e829089df81557bf4aba3338f8d0f653ceabded` | `tests/qemu_probe_gate.sh` |
| `memcg_track.ko` | `01564fb7bdd62a16bcdb75f4a2382322c9f815263d17991d60e33473f05611c1` | `tests/qemu_probe_gate.sh` |
| `sched_track.ko` | `5ef7443414c4d4f660703dd7f0c463d6fc79cc0bb3c84dae4919a2bc985bb69e` | `tests/qemu_probe_gate.sh` |
| `lsm_track.ko` | `36d8d89092b0338b7b55eaaa6ffe016ce93adbd558a0e9f1d60f2782187300b5` | `tests/qemu_probe_gate.sh` |
| `tcp_track.ko` | `5d65e2035983de7e69347d91fa1fe401a80522b0fe57c94c290dd1cb4d8ca639` | `tests/qemu_probe_gate.sh` |
| `iouring_track.ko` | `bf72def5e34c5f4a451102a357fef6071462a5d6e7471072514f8d8d68d29768` | `tests/qemu_probe_gate.sh` |
| `syscall_track.ko` | `9a122cfdcb02739d7b106e057548c37d0c7cdac74dd843a74cbb3104dce03ca9` | `tests/qemu_probe_gate.sh` |
| `vma_wrap.ko` | `12dcf37c9cc41b0be6188d2b5dc67e6bb9a0d34ea487960561caf9a6e0b538b2` | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| `damon_ctl.ko` | `397a337357b3f90558685c29cc453a764083981a5f22a3a2fab60436e85e3a0d` | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| `landlock_mod.ko` | `23de75f0f8179513d4a6b77955aa9dbd75730600e29c27266ac0132d64728d6b` | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| `sched_policy.ko` | `29938c44f869d2071ed0b4c153bb54f0ffdc22b66bd4cb003fb485cffac85b51` | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| `cachestat_mod.ko` | `fe55810494edfec65de54bdb62fdbbda7f4e15947921c4c633e08cbe55cfb1dd` | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| `scprobe.ko` | `045b4e59c3ece136fcceaf43296c6c8391f2f302a05454378cab6e6011dfd81e` | `tests/qemu_probe_gate.sh` |
| `mglru_probe.ko` | `d42972f8ce04dddcbbf100c9d6cd7ed7b3fc78cfd50d3907a3030b68c725a312` | `tests/qemu_mglru_gate.sh` |
| `vmscan_hook.ko` | `255771ed0649e06e67e9921735aa4762815074456ec8e6bc25344235a7063fe3` | `tests/qemu_vmscan_hook_gate.sh` |
| `ktramp.ko` | `c9ebea2683238227c36db5858531ee5a1908ca3da5c83ccc55988e2effdeae18` | `tests/qemu_ktramp_gate.sh + tests/qemu_ktramp_stageN_gate.sh` |
| `tcp_md5.ko` | `901c4835e920a52e717e8851d3fe2c816845063324382b943c02a8d13e748256` | `tests/qemu_tcp_md5_gate.sh + tests/device_deep_test.sh tcp_md5` |
| `ntsync.ko` | `186682b3445f4e87dd02b726ed90cfbcc4349f7005e0f0955eafdad2c1ed9e79` | `tests/qemu_ntsync_gate.sh + tests/qemu_probe_gate.sh` |

Измерено в QEMU на точном стоковом `Image` (`-smp 1`, `maxcpus=1`; SMP stress-гейт — `-smp 4` MTTCG) — обновлено 2026-12-21 под артефакты, закреплённые выше:

- **вход:** `cfi: not using shadow for module kbootstrap`; `/proc/kbootstrap` отдаёт `payload_result=42`. Заглушка `__cfi_check` начинается с `bti jc` — голый `ret` вызвал реальную `bad mode` BTI-панику на устройстве при зелёном QEMU TCG.
- **text patch:** `__arm64_sys_getpid` сохранён, прошит `mov w0,#0; ret`, вернул `0`, восстановлен, вернул `118`; SMP-guard отклоняет патч на мульти-CPU (`*_GUARD_OK`, `patched=0`).
- **MGLRU-стек (ktramp + vmscan_hook):** гейты Stage E/K/L/M PASS на закреплённых артефактах (холодная политика: `calls=91`, подавление `y80`/`t5`, ветки возраста 8/9, refault ветка 2, restore/unload чистые); гейт `vmscan_hook` `calls=89 scans=18903 moved=9374640 ttl_ms=20000 pgscan_file=8424`; гейт `shrink_node_memcgs` `sn_calls=3 sn_boost=1 pgscan_file=2208`; stack-гейт (оба пропатчены) `ktramp calls=88 vmscan scans=20666 moved=9206296`.
- **SMP stress-гейт (новый):** 4 vCPU MTTCG, форк-стрессор mmap/munmap/open/sched + busy-sh циклы → **20/20** модулей PASS, скан crash-сигнатур в окне READY..DONE. В ревью 2026-12-21 он поймал пять реальных дефектов до выхода на устройство (`find_get_page` inline, short-return proc-write, `schedule_work` под rq-lock, CFI-стаб `delayed_work_timer_fn`, парсинг `enforce`). Статический линтер `tools/audit_hook_safety.mjs`: `files=21 violations=0 warnings=0`.
- **глубокие точки входа 7.4:** `sched_policy` SMP `applies=142` (устройство `15`); `vma_wrap` устройство `wraps=1793`; `landlock_mod` устройство `allowed=55 denied=21` (scoped-sh deny, control-файл exempt); `damon_ctl` `min_age` применён+восстановлен, `writes_ok=3`; `cachestat_mod` `present=8 uptodate=8`.
- **устройство (2026-12-21):** boot `72a72194`, **18/18** поштучных тестов PASS под forensic watcher, без зависаний; установленный единый 20-модульный пакет грузится `all healthy` через `runtime-loader.sh`, глубокие модули инертны по умолчанию (`attached=0`, `enforce=0`, `enabled=0`).

Как генерируется reclaim-нагрузка (и почему `tmpfs` не подходит), описано в [`docs/MEASURING-RECLAIM.md`](docs/MEASURING-RECLAIM.md).

## Пайплайн релиза

<p align="center">
  <img src="assets/pipeline.svg" alt="Пайплайн релиза: исходники, сборка, QEMU-гейт, versions.json, документация и ассеты, гейт версий, релиз" width="100%">
</p>

Релиз — это всегда одни и те же семь шагов, и гейт, который его проверяет, — тот
же скрипт, что выполняется в CI. Чеклист под схемой: [`docs/RELEASE.md`](docs/RELEASE.md).


## Дорожная карта

<p align="center">
  <img src="assets/roadmap.svg" alt="Дорожная карта: вход, text patch, трамплин, policy hooks, бэкпорт 7.4, parity" width="100%">
</p>

| стадия | состояние | содержание |
|---|---|---|
| M0 вход | **готово** | LKM + CFI-мост + raw payload |
| M1 text patch | **готово** | save / patch / verify / restore |
| M2 трамплин | **готово** | замена функции целиком |
| M3 policy hooks | **готово** | Stage E поколенческая политика, shadow refault distance, SMP-safe патчинг, restore/unload |
| M4 бэкпорт 7.4 | **готово** | Stage F: per-memcg часы scan-эпох (`seq`/`win`), порог refault по окну, young/cold по эпохе |
| M5 parity | **семантическое ядро готово** | Stage N режим 4: часы поколений 7.4 (`should_run_aging`/`inc_max_seq`/`inc_min_seq`), recency `lru_gen_test_recent`, `min_ttl` по `timestamps` под реальным reclaim; runtime-бэкпорт списков `lru_gen` — следующая волна в `ktramp`/`vmscan_hook` (см. очередь в аудите) |
| M6 резидентные часы | **готово** | Stage K: per-memcg 4-bucket резидентная гистограмма поколений, сдвиг старения, часы `min_seq`/`window` |
| M7 глубокие точки входа 7.4 | **готово** (2026-12-21) | `vma_wrap`, `sched_policy`, `landlock_mod`, `damon_ctl`, `cachestat_mod` — probe + SMP stress 4 vCPU + поштучные device-тесты |

Probe — это не бэкпорт. M3/M4 закрыты с поведенческим evidence и явным gap-list;
QEMU и явным списком пробелов; дельта 5.10 → 7.4 измерена в
[`docs/BACKPORT-7.4.md`](docs/BACKPORT-7.4.md).

## Версии

> На вкладке GitHub Releases остаётся только **текущий** релиз: `tools/release_prune.sh`
> (автоматически запускается из `.github/workflows/release.yml` при каждой публикации)
> удаляет старые релизы и их ассеты; git-теги и эта история сохраняются. Полные заметки:
> [`CHANGELOG.md`](CHANGELOG.md).

| тег | что вошло |
|---|---|
| [v2.1.7](https://github.com/kosoymiki/vendor-kernel-runtime-entry/releases/tag/v2.1.7) | `tcp_md5` 1.1.0: собственный IPv4+IPv6 TCP MD5SIG + TCP-AO (RFC 5925/5926), свои HMAC-SHA1/256 + AES-128-CMAC, 11 хуков, QEMU 17/17 + SMP device PASS |
| [v2.1.6](https://github.com/kosoymiki/vendor-kernel-runtime-entry/releases/tag/v2.1.6) | новый модуль `ntsync` (22-й): runtime-порт NT-примитивов 7.4, /dev/ntsync sem/mutex/event + wait_any/wait_all |
| [v2.1.5](https://github.com/kosoymiki/vendor-kernel-runtime-entry/releases/tag/v2.1.5) | обработчики futex2 449/454/455/456 в диспетчере syscall_track (валидация 7.4, делегирование в vendor-ядро) |
| [v2.1.4](https://github.com/kosoymiki/vendor-kernel-runtime-entry/releases/tag/v2.1.4) | `syscall_track` 1.1.0: trampoline-диспетчер el0_svc, собственные обработчики cachestat(451)/mseal(462)/epoll_pwait2(441) из 7.4 |
| [v2.1.3](https://github.com/kosoymiki/vendor-kernel-runtime-entry/releases/tag/v2.1.3) | `landlock_mod` 1.1.0: runtime-порт доменов/правил Landlock (собственные rulesets, restrict-слои, enforcement на file-open) |
| [v2.1.2](https://github.com/kosoymiki/vendor-kernel-runtime-entry/releases/tag/v2.1.2) | бэкпорты очереди-2: реестр жизненного цикла VMA `vma_wrap` 1.1.0 (7.4 `mm/vma.c`), семантика codetag в `alloc_tag` 1.1.0, слой ops-решений sched_ext в `sched_policy` 1.1.0 |
| [v2.1.1](https://github.com/kosoymiki/vendor-kernel-runtime-entry/releases/tag/v2.1.1) | единая база из 21 модуля (`module.zip`): новый собственный бэкпорт `tcp_md5` 7.4 при `CONFIG_TCP_MD5SIG=n`, семантические часы M5 Stage N в `ktramp`, полный порт 7.4 `cachestat_mod`, режимы 0-5 `mglru_probe`, поверхность damon_ctl на 21 параметр |
| [v2.1.0](https://github.com/kosoymiki/vendor-kernel-runtime-entry/releases/tag/v2.1.0) | единая растущая база из 20 модулей (`module.zip`), 5 глубоких точек входа 7.4, 8 observability-трекеров, kpaniclog, фиксы ревью (kretprobe override возврата, CFI-стаб `cfi_jt`, rq-safe workqueue-политика, 17 фиксов write-return, SMP-guard text-patch), SMP stress-гейт + статический hook-линтер, обновлённые EN/RU доки + 11 инфографик |
| `v1.0.0` | vendor-ABI LKM, CFI-мост, payload bus, пакет KernelSU |
| `v1.0.1` | двуязычная документация, полные цепочки адаптации и CVE |
| `v1.0.2` | `kpatch` (text patch), `mglru_probe` Stage A/B, матрица входа |
| `v1.0.3` | `ktramp` (трамплин), real-reclaim гейт, SVG-инфографика, новый README |
| `v1.0.4` | `mglru_probe` mode 5 (политика приоритета), A/B reclaim-гейт, измеренные числа стадии |
| `v1.1.0` | MGLRU Stage E: поколенческая young/cold-политика, shadow refault distance, `delta/pre`-гейт, restore/unload, `mglru_probe` 1.0.5 |
| `v1.2.0` | MGLRU Stage F (M4 subset): per-memcg часы scan-эпох `seq`/`win`, порог refault по окну, 31/31 unit-тестов |
| `v1.3.0` | MGLRU Stage G (M5): адаптивный ttl, ветки возраста 8/9, `vmscan_hook` кастомный `shrink_lruvec`, parity-report, 38/38 unit-тестов |
| `v1.4.0` | stack-гейт: политика `ktramp` + кастомный `shrink_lruvec` `vmscan_hook` компонуются под реальным reclaim (`calls=112`, `scans=8579`, `pgscan=8210`), restore/unload чистые |
| `v1.5.0` | `vmscan_hook` ротация молодых страниц (`moved=8323`, `ttl_ms=20000`) |
| `v1.6.0` | Stage H: поколенческая сортировка inactive-списков (oldest-first), `buckets=5743/865/0/8.9M`, `pgscan=9045` |
| `v1.7.0` | Stage I: сортировка всех четырёх evictable-списков, folio head normalization, evidence про runtime-выключенный THP |
| `v1.8.0` | Stage J: entry-хук `shrink_node_memcgs` (трамплин с копированием пролога, priority boost), `sn_calls=2`, `pgscan=2144` |
| `v2.0.1` | Безопасность: opt-in `allow_patch` (по умолчанию 0), патчинг только через stop_machine, дренаж in-flight перед выгрузкой, gdb-гейт проверки входа |
| `v2.0.0` | Stage K/L/M: часы поколений (`min_seq`/window), bloom горячих страниц, ярусный скан поколений, порог `min_ttl` — функциональный паритет MGLRU |
| `v1.9.0` | Stage K: per-memcg резидентная гистограмма поколений, `min_seq`/window-часы |
| `v1.5.0` | `vmscan_hook` 1.1.0: ротация молодых страниц (`moved`, `ttl_ms`), воспроизводимый `.ko`, переработанная шапка, пять новых инфографик, гейт расширен на `module.prop` в `dist/` |

## Документация

| документ | RU | EN | что внутри |
|---|---|---|---|
| Гайд по адаптации | [ADAPTING.ru](docs/ADAPTING.ru.md) | [ADAPTING](docs/ADAPTING.md) | полная цепочка, рефлексия по шагам, разбор ошибок |
| Матрица входа | [ENTRYPOINTS.ru](docs/ENTRYPOINTS.ru.md) | [ENTRYPOINTS](docs/ENTRYPOINTS.md) | каждый механизм с evidence и границами |
| Измерение reclaim | — | [MEASURING-RECLAIM](docs/MEASURING-RECLAIM.md) | как заставить QEMU реально сканировать file LRU |
| MGLRU probe | [MGLRU.ru](docs/MGLRU.ru.md) | [MGLRU](docs/MGLRU.md) | статус Stage A/B, что **не** является parity |
| vmscan hook | [VMSSCAN-HOOK.ru](docs/VMSSCAN-HOOK.ru.md) | [VMSSCAN-HOOK](docs/VMSSCAN-HOOK.md) | кастомный `shrink_lruvec`, политика ротации, счётчики |
| CVE-патчи | [CVE-PATCHING.ru](docs/CVE-PATCHING.ru.md) | [CVE-PATCHING](docs/CVE-PATCHING.md) | шаблон defensive runtime-митигации |
| Методология | — | [METHODOLOGY](docs/METHODOLOGY.md) | как анализируется цель и что гейтится |
| Безопасность | — | [SECURITY](docs/SECURITY.md) | модель угроз, граница доверия, режимы отказа |
| Карта бэкпорта 7.4 | [BACKPORT-7.4.ru](docs/BACKPORT-7.4.ru.md) | [BACKPORT-7.4](docs/BACKPORT-7.4.md) | измеренная дельта, syscalls, порядок фич, глубокие точки входа |
| Код-ревью 2026-12-21 | [CODE-REVIEW.ru](docs/CODE-REVIEW-20261221.ru.md) | [CODE-REVIEW](docs/CODE-REVIEW-20261221.md) | полное ревью модулей, локализация инцидентов, находки D1–D20 |
| Аудит полноты 2026-12-22 | [COMPLETENESS-AUDIT.ru](docs/COMPLETENESS-AUDIT-20261222.ru.md) | [COMPLETENESS-AUDIT](docs/COMPLETENESS-AUDIT-20261222.md) | вердикт 100% задумки по каждому модулю, честные tier-границы, сводка гейтов |
| Процедура релиза | — | [RELEASE](docs/RELEASE.md) | бамп версии по языкам, докам, графике и единому модулю |

## Модель безопасности и границы

Это **произвольное исполнение кода в ядре**. Неверный модуль может вызвать
panic, повредить память или окирпичить устройство. Репозиторий построен вокруг
этого факта:

- **Сначала QEMU.** Каждый модуль проходит гейт на точном стоковом `Image`,
  прежде чем о нём вообще говорят, что он работает.
- **Никакого `rmmod` до restore.** Модуль, пропатчивший текст, обязан вернуть
  оригинал, и restore должен быть наблюдён, прежде чем обсуждать выгрузку.
- **`nosync` — только один CPU.** `aarch64_insn_patch_text_nosync` не
  останавливает другие CPU. На SMP нужен `aarch64_insn_patch_text`/`stop_machine`
  и проверка под нагрузкой.
- **CFI-мост локален для модуля.** Проверки отключены для модуля, не для ядра.
  Код модуля — доверенный; подписывайте и ревьюйте его соответственно.
- **Универсального бинаря нет.** Профили per-target; несовпавший `.ko`
  отбрасывается by design.

Перед загрузкой на устройство прочитайте [`docs/SECURITY.md`](docs/SECURITY.md).

## Структура репозитория

```
assets/      одиннадцать генерируемых SVG (banner, advantages, pipeline, package, hook, architecture, matrix, roadmap, evidence, library, deep-modules)
kernel/      исходник базового модуля + CFI-мост
modules/     22 исходника модуля: probe, 8 observability-трекеров, 6 глубоких точек входа 7.4
module/      шаблон пакета KernelSU / ReSukiSU + единый runtime loader
tools/       сборщик под цель, сборщик единого модуля, hook-safety линтер, ELF/ABI/CRC-гейты, delta + asset-тулинг
profiles/    профили целей (референс: RMX3709 5.10.236)
tests/       static checks, probe + SMP stress QEMU-гейты, device-тест с breadcrumbs, freestanding стрессоры
docs/        адаптация, матрица входа, reclaim, MGLRU, CVE, карта бэкпорта, код-ревью, методология, безопасность
```

Инфографика генерируется, а не рисуется руками: `python3 tools/make_assets.py`
детерминированно пересобирает все одиннадцать SVG, валидирует XML и геометрию, а
статический гейт перерендеривает их, чтобы поймать правку руками. Меняйте
генератор, а не ассет.

## Участие

- Держите evidence рядом с изменением: модуль без QEMU-гейта не мержится.
- Один логический change на коммит; документация и код едут вместе.
- Новые цели — в `profiles/<device>-<kernel>/profile.env` с реально
  наблюдёнными входами и оффсетами, без догадок.
- Probe обязан называться probe: `probe`, `experimental` или `stable probe`.
  «Backported» зарезервировано для измеренной parity.
- Перед pull request: `python3 tools/check_versions.py && bash tests/static_checks.sh`.
  Бамп версии, который пропустил язык, таблицу или сгенерированный ассет,
  падает на этом гейте by design — см. [`docs/RELEASE.md`](docs/RELEASE.md).

## Источники ресерча

Структура README и документации опирается на первичные источники, accessed
2026-11-10 через headless browser (stealth-browser MCP):

| источник | для чего использован |
|---|---|
| [GitHub Docs — About the repository README file](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes) | что ожидается от README |
| [GitHub Docs — basic writing and formatting](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax) | Markdown, изображения, HTML-блоки |
| [Best-README-Template](https://github.com/othneildrew/Best-README-Template) | порядок секций, TOC, строка бейджей |
| [awesome-readme](https://github.com/matiassingers/awesome-readme) | критерии оценки (баннер, бейджи, TOC, скриншоты, шаги установки) |
| [shields.io](https://shields.io/) | синтаксис статических и динамических бейджей |
| [Mermaid docs](https://mermaid.js.org/syntax/flowchart.html) | конвенции диаграмм (использован SVG — ради офлайн-детерминизма) |

## Лицензия

GPL-2.0-only. Модули ядра должны быть GPL-совместимыми.
