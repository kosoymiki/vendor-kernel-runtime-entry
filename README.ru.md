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
| [`kpatch`](modules/kpatch/) | 1.0.3 | probe | save → `aarch64_insn_patch_text_nosync` → проверка → restore; SMP-патч отклоняется по умолчанию | ``getpid 114 → 0 → 118` · SMP guard EPERM` · `6c866457…` |
| [`vma_track`](modules/vma_track/) | 1.0.0 | observability | kprobe на `do_mmap`/`do_munmap`/`__do_munmap`/`exit_mmap`: точные счётчики жизненного цикла VMA | `hooks 1/1/1/1 · device `do_mmap=3390`` · `62b0ba26…` |
| [`alloc_tag`](modules/alloc_tag/) | 1.0.0 | observability | kprobe на `__alloc_pages_nodemask`/`__free_pages`: side-table по caller-LR (64 слота) + гистограмма order | `hooks 1/1 · device `allocs 18227→97581`` · `e400972b…` |
| [`memcg_track`](modules/memcg_track/) | 1.0.0 | observability | счётчики charge-пути memcg (`__mem_cgroup_charge`, `try_charge_swap`; uncharge честно unresolved) | `device charge hits 20201 · uncharge unresolved (honest)` · `60cb619a…` |
| [`sched_track`](modules/sched_track/) | 1.0.0 | observability | счётчики `finish_task_switch`/`__schedule`; `prev` = x0; baseline для sched_ext | `device `finish_switch=10626` · prev=x0` · `e7668fd5…` |
| [`lsm_track`](modules/lsm_track/) | 1.0.0 | observability | счётчики `security_*` и `selinux_*` (file_open, inode_permission) | `device `file_open=486 inode_permission=15399`` · `49951e0a…` |
| [`tcp_track`](modules/tcp_track/) | 1.0.0 | observability | счётчики `tcp_v4_connect`, `inet_csk_accept`, `tcp_v4_do_rcv`; `tcp_md5_hash` отсутствует (честно) | `device `connects=1 accepts=1 rcvs 2→27` · md5 absent` · `b74c24b9…` |
| [`iouring_track`](modules/iouring_track/) | 1.0.0 | observability | счётчики `__arm64_sys_io_uring_enter/setup`; аргументы из user pt_regs | `hooks 1/1 · 0 hits (no users)` · `fb89758e…` |
| [`syscall_track`](modules/syscall_track/) | 1.0.0 | observability | наличие и хиты 7.4-обёрток syscall (present/absent честно) | `io_uring_enter present · 7 absent (honest)` · `96c1f83f…` |
| [`vma_wrap`](modules/vma_wrap/) | 1.0.0 | deep entry | kretprobe `do_mmap` (аргументы + возврат) в shadow-кольцо VMA (64 слота, seqlock); по умолчанию отсоединён | `SMP gate PASS · device `wraps=1793`` · `73b14d19…` |
| [`damon_ctl`](modules/damon_ctl/) | 1.0.0 | deep entry | `/proc/damon_ctl` управляет штатными sysfs-параметрами damon_reclaim через `filp_open`/`kernel_write` | `device min_age 60000000 applied+restored · `writes_ok=3`` · `49cf8d8d…` |
| [`landlock_mod`](modules/landlock_mod/) | 1.0.0 | deep entry | kretprobe LSM-open: comm-scoped boundary allowlist, control-файл exempt, инертен без цели | `device `allowed=55 denied=21` · scoped sh deny + control exempt` · `3ce3c713…` |
| [`sched_policy`](modules/sched_policy/) | 1.0.0 | deep entry | kprobe `finish_task_switch` (prev=x0) + кольцо + self-polling delayed work (`cfi_jt` стаб), `set_user_nice` | `SMP `applies=142` · device `applies=15`` · `e72e9348…` |
| [`cachestat_mod`](modules/cachestat_mod/) | 1.0.0 | deep entry | учёт диапазона cachestat через `pagecache_get_page` + `Page*`-аксессоры; слот 451 вне таблицы — честно | `device `present=8 uptodate=8`` · `594af8fc…` |
| [`scprobe`](modules/scprobe/) | 1.0.0 | probe | offset-проба `scan_control` (6 строк в dmesg), offset 0x2b/0x2c | `6-line offset probe · offsets 0x2b/0x2c` · `045b4e59…` |
| [`mglru_probe`](modules/mglru/) | 1.0.7 | экспериментальный | kprobe reclaim-path + реальная политика `scan_control.priority` (0x2b), атомарные счётчики, чистый rmmod | `mode 0/5: `get_scan_count 109→11`, `pgscan 6071→2464`` · `ddfcff85…` |
| [`vmscan_hook`](modules/vmscan_hook/) | 1.5.1 | экспериментальный | кастомный `shrink_lruvec`, 4-списковая сортировка, entry-хук `shrink_node_memcgs`; SMP-guard `allow_patch=0` | ``calls=89 scans=18903 moved=9374640` · SMP guard` · `255771ed…` |
| [`ktramp`](modules/ktramp/) | 1.5.2 | экспериментальный | Stage K/L/M MGLRU parity + `allow_patch` opt-in + SMP-guard + проверка входа | `Stage E/K/L/M gates PASS · SMP guard` · `84feb25d…` |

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
sha256 84feb25d9e916d5991f5446a48c3bddd930a85298e0daf136966d04bc29bb74d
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
| `kpatch.ko` | `6c866457d0d5d14472f9410361df94fa0e9d28fed952cc4e08641202ef328e18` | `tests/qemu_probe_gate.sh` |
| `vma_track.ko` | `62b0ba26f8fa82b95683b9e5abf7614a7b19df9290efa1c308013dbfd228aefa` | `tests/qemu_probe_gate.sh` |
| `alloc_tag.ko` | `e400972b4c7709f3d2f336ded6c033e0e418fc03802be93cfe35031574aef3cf` | `tests/qemu_probe_gate.sh` |
| `memcg_track.ko` | `60cb619a6450c0fc8f8c20082a9cdce6901c8f8f6b2183d2285e0efdb2fd21b4` | `tests/qemu_probe_gate.sh` |
| `sched_track.ko` | `e7668fd56e7b60660adbeeb7bde363a8fcfe43079032037457c5344486ab93e9` | `tests/qemu_probe_gate.sh` |
| `lsm_track.ko` | `49951e0ad07d6e6be08230f44e93b2ef6aea52e22396e2b4ebc1362bfac498c7` | `tests/qemu_probe_gate.sh` |
| `tcp_track.ko` | `b74c24b94e49d17f3a5ecf6d6545c99d7268e4eea180a927b21eb83c691d071f` | `tests/qemu_probe_gate.sh` |
| `iouring_track.ko` | `fb89758e7f938744fe2999002b67e0505c93a6e0da321c3db8949504ed14ea6a` | `tests/qemu_probe_gate.sh` |
| `syscall_track.ko` | `96c1f83f51352cdae7120d42d340c7037de02f08641b5946142d7dfa8d86cb9e` | `tests/qemu_probe_gate.sh` |
| `vma_wrap.ko` | `73b14d1925665561c861681e802bba486633ae053a12a48765af9b80fd1ac208` | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| `damon_ctl.ko` | `49cf8d8dd2330de520964fc09e3b72c623d1404f6bcbd358436408caaa16cb9a` | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| `landlock_mod.ko` | `3ce3c7135410efcd122dd438fcc37859e708dadeee89f50e13b3d1c2df0b8f74` | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| `sched_policy.ko` | `e72e934890c8aad1a5b61067e1ed544a017e61b16b926393931c240e45f92e0d` | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| `cachestat_mod.ko` | `594af8fc998d351800be8e97fe686f052bfd81305d2569f443ea5c4afcab31aa` | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| `scprobe.ko` | `045b4e59c3ece136fcceaf43296c6c8391f2f302a05454378cab6e6011dfd81e` | `tests/qemu_probe_gate.sh` |
| `mglru_probe.ko` | `ddfcff85f8307be55d2194f81cc1cd5e69e9649da08a502cf4a4fbb7815537eb` | `tests/qemu_mglru_gate.sh` |
| `vmscan_hook.ko` | `255771ed0649e06e67e9921735aa4762815074456ec8e6bc25344235a7063fe3` | `tests/qemu_vmscan_hook_gate.sh` |
| `ktramp.ko` | `84feb25d9e916d5991f5446a48c3bddd930a85298e0daf136966d04bc29bb74d` | `tests/qemu_ktramp_gate.sh` |

Измерено в QEMU на точном стоковом `Image` (`-smp 1`, `maxcpus=1`; SMP stress-гейт — `-smp 4` MTTCG) — обновлено 2026-12-21 под артефакты, закреплённые выше:

- **вход:** `cfi: not using shadow for module kbootstrap`; `/proc/kbootstrap` отдаёт `payload_result=42`. Заглушка `__cfi_check` начинается с `bti jc` — голый `ret` вызвал реальную `bad mode` BTI-панику на устройстве при зелёном QEMU TCG.
- **text patch:** `__arm64_sys_getpid` сохранён, прошит `mov w0,#0; ret`, вернул `0`, восстановлен, вернул `118`; SMP-guard отклоняет патч на мульти-CPU (`*_GUARD_OK`, `patched=0`).
- **MGLRU-стек (ktramp + vmscan_hook):** гейты Stage E/K/L/M PASS на закреплённых артефактах (холодная политика: `calls=91`, подавление `y80`/`t5`, ветки возраста 8/9, refault ветка 2, restore/unload чистые); гейт `vmscan_hook` `calls=89 scans=18903 moved=9374640 ttl_ms=20000 pgscan_file=8424`; гейт `shrink_node_memcgs` `sn_calls=3 sn_boost=1 pgscan_file=2208`; stack-гейт (оба пропатчены) `ktramp calls=88 vmscan scans=20666 moved=9206296`.
- **SMP stress-гейт (новый):** 4 vCPU MTTCG, форк-стрессор mmap/munmap/open/sched + busy-sh циклы → **19/19** модулей PASS, скан crash-сигнатур в окне READY..DONE. В ревью 2026-12-21 он поймал пять реальных дефектов до выхода на устройство (`find_get_page` inline, short-return proc-write, `schedule_work` под rq-lock, CFI-стаб `delayed_work_timer_fn`, парсинг `enforce`). Статический линтер `tools/audit_hook_safety.mjs`: `files=21 violations=0 warnings=0`.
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
| M5 parity | **частично** | runtime-подмножество Stage L/M (адаптивный ttl, bloom, `min_ttl`, кастомный `shrink_lruvec`); семантический source-port в работе |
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
modules/     20 исходников модулей: probe, 8 observability-трекеров, 5 глубоких точек входа 7.4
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
