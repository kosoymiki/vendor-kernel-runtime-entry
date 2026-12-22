# Полное код-ревью модулей h2-runtime-entry и локализация зависаний (2026-12-21)

Область: все 20 модулей `h2-runtime-entry` (19 в `modules/` + `kernel/kbootstrap_core.c`),
`module/runtime-loader.sh`, сборщик `tools/build_unified_module.sh`, коллектор/ватчер
`collect_panic_evidence.sh`.

Метод (не выборочный grep, а полное чтение):
1. Прочитан каждый `*_core.c` целиком; спорные места сверены с вендорным деревом
   `~/realme-gt3-kernel` (ABI функций, контекст вызова, layout структур).
2. Контекстный аудит хендлеров: какие API можно звать в kprobe/kretprobe/pre/post handler
   (IRQ-off/preempt-off, иногда под rq-локом), что можно только в process-context (proc write).
3. Новый статический чекер `tools/audit_hook_safety.mjs` (8 правил) — запускается на каждом
   изменении; сейчас `files=21 violations=0`.
4. Новый SMP-гейт `tests/qemu_smp_stress_gate.sh`: 4 vCPU (MTTCG), insmod + setup + форк-стрессор
   (mmap/munmap/open/read/sched_yield, `tests/stress_guest.c`) + busy-sh циклы, затем rmmod;
   падает на любом crash-паттерне в окне READY..DONE.
5. Новый device-верификатор `tests/device_deep_test.sh`: один модуль за вызов, durable breadcrumb
   (`/data/local/tmp/h2-test-breadcrumb.log`, sync перед каждым шагом).

## 1. Локализация инцидентов 2026-12-21

| # | Время (local) | Boot до | Что происходило | Локализация | Трейс |
|---|---|---|---|---|---|
| A | 18:24:32 | 26d2d82b | device-скрипт: rmmod/insmod deepened `alloc_tag` + `tcp_track`, затем `sleep 2` → через ~2 с всё замерло | не локализовано однозначно: оба модуля по отдельности стабильны на следующем boot; класс — reload двух kprobe-трекеров под живым трафиком | нет (hard hang) |
| B | ~18:45:1x | 5ad9b8cb | attach `vma_wrap` (v1: `aarch64_insn_patch_text` + copied-prologue trampoline на `do_mmap`) | **воспроизведено**: load-only стабилен, attach вешает SMP | нет (hard hang) |
| C | 18:57:36 | f927ef0c | `damon_ctl` OK 18:57:31, `landlock_mod` OK 18:57:35, `sched_policy` insmod OK 18:57:35 → loader (`sleep 1` перед health OK) не завершился | окно загрузки `sched_policy`; в коде найдены 2 критических дефекта хендлера (см. D1/D2), оба исправлены; точная строка конкретного hang не доказана (нет трейса) | нет (hard hang; ручной reset 18:58:40) |
| D | 19:09:54 | d897a5ea | deep-модули НЕ загружались (grep=0 в kmsg+logcat, runtime.log без изменений, ksud-строк нет); в 19:08:33–42 завершились сборка и 2 QEMU-гейта; `wdog_util` 19:09:10.77 видит все 8 CPU (ping 0xff); logcat до 19:09:03.359, kmsg до 19:09:14.05; bootloader: `kernel crash Minidump [19:09:54]` | **не установлено**; `hypothesis:` редкий race в persistent 15-модульном наборе под нагрузкой сборки/стресса либо вендорный дефект; все-CPU atomic deadlock не оставляет трейса (в конфиге нет soft/hard-lockup детекторов) | нет |

Что проверено по каналам паники:
- `pstore`: `ramoops` зарегистрирован (`console_size=262144`, `pmsg_size=2097152`), но
  `record_size=0` — dmesg-зоны нет; после PON/minidump-сброса `/sys/fs/pstore` пуст. Реальные
  паники (16:25 BTI) доходят через OEM `SYSTEM_LAST_KMSG.txt` + `minidump.bin` (обновлены 16:25).
- `critical.log` (`/data/persist_log/criticallog/persist/critical.log`) на 18:27, 18:47, 18:58 и
  19:10 дописывает **идентичную** запись BTI-паники 16:25 (тот же 64-битный stackhash,
  `COMM=ksud`). Доказано, что это stale-реплей: в 18:47 attach `vma_wrap` выполнялся из `sh`,
  никакого `ksud` не запускалось. Как свежее доказательство паники не используется.
- Потоки watcher'а при hard hang обрываются без panic-строки (даже реальная паника 16:25 не
  попала в kmsg-поток — читатель `/dev/kmsg` не успевает). Поэтому «паника поймана» = только
  pstore/OEM-канал; hard hang = только хвост потоков + breadcrumb.
- Ватчер запущен (boot-hook `/data/adb/service.d/97-h2-panic-watch.sh`, один parent + subshell
  дети). Исправлены ложные паттерны: `oops:` (матчил `ramoops:`) и `tombstone`
  (матчил `HybridSwap: ... tombstoned`); добавлены `bad mode in`, `unable to handle kernel`,
  `kernel bug at`, `general protection fault`, `fatal signal`, `internal error`.

## 2. Почему старые модули работают, а новые падали по одному

- **Старые 15** — наблюдатели: kprobe-хендлеры только `atomic_inc` и запись последнего значения,
  без блокировок/спящих вызовов; всё, что меняет поведение (text patch, policy), выключено по
  умолчанию (`allow_patch=0`, `patched=0`, `policy_mode=0`). Проверены временем и QEMU.
- **Новые deep-модули** сразу трогали горячие пути новыми механиками:
  - text patch (`aarch64_insn_patch_text`, stop_machine) + copied-prologue trampoline на
    `do_mmap` (vma_wrap v1) — останов всех CPU без printk;
  - `set_user_nice()` внутри pre-handler `finish_task_switch` (rq lock удерживается) — deadlock;
  - неверный ABI-регистр (`prev` из `regs[1]` вместо `x0`) — deref мусорного указателя;
  - kprobe `post_handler` на входе функции для override возврата — не видит return value
    (enforce был no-op);
  - глобальный `-EACCES` на open без target comm (сужено до comm-scoped).
- **Инструментальная причина класса**: старый QEMU-гейт — `-smp 1`, только `insmod`+`cat /proc`;
  он не исполняет ни один хендлер под конкуренцией. Новые механики дебютировали сразу на
  8-CPU устройстве. Теперь: SMP-гейт на 4 vCPU со стрессом + статический чекер + device-тест по
  одному модулю с breadcrumb.

## 3. Таблица находок

| ID | Файл | Severity | Дефект | Механизм / доказательство | Фикс |
|---|---|---|---|---|---|
| D1 | `modules/sched_policy/sched_policy_core.c` | P0 | `prev` читался из `regs[1]` | вендор `kernel/sched/core.c:3840`: `static struct rq *finish_task_switch(struct task_struct *prev)` — единственный аргумент в `x0`=`regs[0]`; `regs[1]` — не аргумент → `strncmp(prev->comm, ...)` по мусорному адресу | `prev = regs[0]`; то же исправлено в `sched_track` (`last_prev`) |
| D2 | `sched_policy` | P0 | `set_user_nice()` в pre-handler `finish_task_switch` | хендлер исполняется под `rq->lock` (IRQ-off) → `set_user_nice` берёт тот же rq lock → self-deadlock и каскад по всем CPU | кольцо `sp_ring[8]` (get_task_struct в хендлере, без put) + workqueue `sp_work_fn` вызывает `set_user_nice` |
| D3 | `sched_policy` | P1 | `put_task_struct(old)` в хендлере | возможное `free_task` в atomic-контексте под rq lock | put только в workqueue/exit; в хендлере только `get_task_struct` + push в кольцо |
| D4 | `sched_policy` | P1 | гонки конфига (`pol_comm` мог читаться без NUL; `pol_enabled`/`pol_nice` без синхронизации); exit: `cancel_work_sync` до `unregister_kprobe` | окно: хендлер после cancel успевает `schedule_work` → UAF после выгрузки | снапшот под `pol_lock`; запись под `pol_mutex`+`pol_lock` (всегда NUL); exit: `pol_enabled=0` → `unregister_kprobe` → `cancel_work_sync` → drain кольца |
| D5 | `modules/landlock_mod/landlock_mod_core.c` | P0 | enforce был no-op | `post_handler` у kprobe на входе функции вызывается после первой инструкции: `regs[0]` — это ещё аргумент `struct file *`, а не return value; `if (regs[0] == 0)` никогда не true | переписано на kretprobe: `ll_entry` сохраняет `file*` в `ri->data`, `ll_ret` читает/меняет `regs[0]` (ret) |
| D6 | `landlock_mod` | P1 | гонки `prefixes/nprefix/enforce/pol_comm`; `strncmp` префикса без границы (`/a` матчил `/ab`); `d_path` без `current->fs`; control-файл мог блокироваться при target=sh | ARM64 weak ordering + не-NUL-terminated чтения; d_path зовёт `get_fs_root_rcu(current->fs)` | спинлок-снапшоты; boundary match (`path[plen]=='\0'||'/'`); guard `current->fs`; `/proc/landlock_mod` всегда разрешён target comm |
| D7 | `modules/cachestat_mod/cachestat_mod_core.c` | P2 | сырой `*(unsigned long *)page` (flags) | хрупко к layout/типизации | `PageUptodate/PageDirty/PageWriteback`; спинлок-снапшот `last_*`; `nr<=65536`; overflow-check парсинга |
| D8 | `modules/vma_wrap/vma_wrap_core.c` | P2 | гонки `shadow_head`/слота (torn shadow), `attached` без lock | SMP-конкуренция kretprobe entry/ret | атомарная выдача слота + seq на слот (seqlock-чтение); mutex на attach/detach |
| D9 | `modules/ktramp/ktramp_core.c` | P1 | exit делал `unregister_kprobe(&ekp/rkp)` даже если регистрация падала | `ekp.pre_handler` ненулевой всегда → unregister незарегистрированного kprobe | флаги `ek_reg/rk_reg` |
| D10 | `ktramp`, `vmscan_hook`, `kpatch` | P0 | text patch на SMP без guard | QEMU-only путь (stop_machine/trampoline; kpatch — двухшаговый nosync) | `allow_smp` (default 0): `num_online_cpus()>1 && !allow_smp → -EPERM` |
| D11 | `modules/mglru/mglru_probe_core.c`, `vmscan_hook` | P3 | неатомарные счётчики на SMP (потерянные инкременты) | `hits[]++`, `accesses++`, `calls++`, `scans+=n` | `atomic_long_t` + `atomic_long_*`; `WRITE_ONCE(policy_mode)` |
| D12 | 8 трекеров | P3 | общий статический read-буфер `/proc` (гонка читателей); `sched_track` `last_prev=regs[1]`; `iouring_track` `last_flags=regs[2]` | параллельные read одного proc | `DEFINE_MUTEX(kbuf_lock)` вокруг read; `regs[0]`; `regs[3]` (flags) |
| D13 | `modules/kpaniclog/kpaniclog_core.c` | P3 | глобальный `kplog_text`; unused vars | гонка read/write | локальный буфер в `kplog_read`; unused удалены |
| D14 | `collect_panic_evidence.sh` | P2 | ложные `PANIC_PATTERN`: `oops:` ловил `ramoops:`, `tombstone` — `tombstoned` в HybridSwap | создавались ложные crash-каталоги | паттерны исправлены (см. §1) |
| D15 | `landlock_mod`, `memcg_track` | P3 | `ll_read` stack frame 2176>2048; unused fwd decl | предупреждения компилятора | префиксы форматируются под локом без копии 1KB; decl удалён |
| D16 | `cachestat_mod` | P1 | `find_get_page` — `static inline` в `include/linux/pagemap.h:337`, в kallsyms отсутствует → `k_find_get_page=0x0`, запросы возвращают -ENOENT | поймано QEMU SMP-гейтом (`find_get_page=0x0`, `rc=-2`); в ядре есть `pagecache_get_page` | резолвится `pagecache_get_page(mapping, idx, 0, 0)` (точный эквивалент inline-обёртки) |
| D17 | все 17 proc-write хендлеров | P1 | возвращали усечённую длину `n` (после trim) вместо исходной `len` | short write → busybox `full_write` ретраит по `f_pos≠0` → `simple_write_to_buffer` пишет в tmp по смещению → мусор → `-EINVAL` («sh: write error: Invalid argument», поймано SMP-гейтом landlock_mod); на устройстве `echo policy ... > /proc/sched_policy` и т.п. могли молча ломаться | возврат `(ssize_t)len` во всех ветках; слишком длинная строка → `-EINVAL` |
| D18 | `sched_policy` (2-я итерация) | P0 | `schedule_work()` вызывался из pre-handler `finish_task_switch` (rq lock удерживается) | `queue_work_on` → `wake_up_worker` → `try_to_wake_up(worker)` → `task_rq_lock(same rq)` → self-deadlock; поймано QEMU SMP-гейтом (гость завис после `STRESS_PARENT_DONE`, `hrtimer: interrupt took 13139584 ns`, timeout 124) | хендлер только кладёт task ref в кольцо; worker — self-polling `delayed_work` (20 мс), перевзводится из process-context; `schedule_delayed_work(0)` из proc-write при включении политики |
| D19 | `landlock_mod` (2-я итерация) | P1 | `enforce 1` парсился как 0 (`tmp[7]` — пробел) | поймано SMP-гейтом: `target=cat`, но `enforce=0`, `LL_DENY_FAIL` | `ev = tmp+7`, пропуск пробелов, `v = (*ev == '1')` |
| D20 | `sched_policy` (3-я итерация) | P0 | `Kernel panic - not syncing: CFI failure (target: delayed_work_timer_fn+0x0/0x34)` при работе `delayed_work` | ядро собрано с CONFIG_CFI_CLANG и **canonical jump tables**: `call_timer_fn+0xe4` проверяет `(fn - table_base)`, а релокация модуля разрешила `delayed_work_timer_fn` в реальный адрес функции (не в стаб); вендорный `__queue_delayed_work` (`kernel/workqueue.c:1665-1671`) прямо документирует, что при CFI `timer->function` должен указывать на jump-table entry; r2-дизасм: таблица стабов, `delayed_work_timer_fn.cfi_jt` = table[0] → `b delayed_work_timer_fn`; `kallsyms` содержит `*.cfi_jt` | `sp_dwork.timer.function = kln("delayed_work_timer_fn.cfi_jt")` после `INIT_DELAYED_WORK` (stub подтверждён QEMU SMP-гейтом: `applies=142`) |

Без изменений (проверено, безопасно): `kbootstrap` (буфер заполняется в init до создания proc,
далее read-only; payload 42 подтверждён QEMU), `scprobe` (печатает 6 раз и замолкает, atomic),
трекеры `vma_track/memcg_track/lsm_track/tcp_track/alloc_tag` (хендлеры — счётчики),
`damon_ctl` (filp_open/kernel_write только в proc-write context — можно спать), `kpaniclog`
dump-path (kmsg_dump notifier; raw-bio на UFS даёт EIO `last_err=-5` → цель снимается guard'ом,
честная граница).

## 4. Что уже работает (verified)

**Статика:** `node tools/audit_hook_safety.mjs` → `files=21 violations=0 warnings=0`.
**Сборка:** `build_unified_module.sh` RC=0; 0 предупреждений в `*_core.c`; unified zip
`dist/unified-h2-runtime-entry/module.zip` (20 модулей); cache hits работают (повторная
сборка после правки одного модуля: `cache_hits=18 built=2`).

**QEMU гейты** (vendor Image 5.10.236, TCG):
- probe (`tests/qemu_probe_gate.sh`, 20 модулей): 20/20 PASS.
- SMP stress (`tests/qemu_smp_stress_gate.sh`, `-smp 4 -accel tcg,thread=multi`, стрессор
  `tests/stress_guest.c` + busy-sh): 19/19 PASS после исправления найденных дефектов:
  - `cachestat_mod`: SMP PASS (`queries_ok=1`, `present=8`-класс);
  - `landlock_mod`: SMP PASS (`LL_DENY_OK` + `LL_CTRL_OK`);
  - `sched_policy`: SMP PASS (`applies=142`, `dropped=0`, чистый rmmod);
  - `kpatch`/`ktramp`/`vmscan_hook`: SMP PASS, `*_GUARD_OK` (write EPERM, `patched=0`/`hooked=0`);
  - остальные 14 — PASS на прогоне 2 (без изменений с тех пор).
- SMP-гейт по ходу ревью поймал 4 реальных дефекта: `find_get_page` inline (D16), short-write
  return (D17), deadlock `schedule_work` под rq lock (D18), CFI failure на
  `delayed_work_timer_fn` (D20), плюс ошибку парсинга enforce (D19).

**Устройство** (`tests/device_deep_test.sh`, по одному модулю за вызов, breadcrumb на диске,
boot `72a72194`, uptime 6941 с, без зависаний): 18/18 режимов PASS:
- `vma_wrap`: attach rc=0, `wraps=1793`, coherent shadow, detach, rmmod;
- `sched_policy`: `policy sh 10` rc=0, `applies=15` (workqueue `set_user_nice`), off, rmmod;
- `landlock_mod`: `allowed=55 denied=21`, scoped-sh deny, control-файл `/proc/landlock_mod`
  exempt, enforce off; (в device-тесте allowlist включает runtime-пути `/system`, `/apex`,
  `/linkerconfig`, Termux usr, `/proc` — динамический линкер открывает библиотеки с comm=cat/sh);
- `damon_ctl`: `min_age 60000000` применён и восстановлен (120000000), enabled-path, `writes_ok=3 writes_fail=0`;
- `cachestat_mod`: `pagecache_get_page=0xffffffea23e08a10`, `present=8 uptodate=8`, rc=0;
- `alloc_tag`: allocs 18227→97581; `tcp_track`: rcvs 2→27, connects=1 accepts=1; `tcp_md5_hash`
  отсутствует (unresolved=1, честно);
- трекеры `vma/memcg/sched/lsm/iouring/syscall`: hooks=1, счётчики идут (memcg charge 20201,
  lsm file_open 486, sched finish_switch 10626, vma do_mmap 3390); `mem_cgroup_uncharge` и 7
  новых syscall-обёрток отсутствуют — unresolved как и раньше (честно);
- `ktramp`/`vmscan_hook`/`kpatch`: SMP text-patch отклонён (rc=1, `patched=0`/`hooked=0`);
  `mglru_probe`: счётчики/хуки; `kpaniclog`: готов (`configured=0` — raw-bio цель снята guard'ом).

## 5. Рекомендации / правила

1. Любой хендлер: только `atomic_*`, bounded-copy, `READ_ONCE/WRITE_ONCE`; никаких локов/спящих
   вызовов/`put_task_struct`/аллокаций GFP_KERNEL. Всё остальное — workqueue из хендлера.
2. Override возврата функции — только kretprobe (`entry_handler` сохраняет аргументы,
   `handler` читает/пишет `regs[0]`). kprobe `post_handler` на входе видит аргументы.
3. ABI-аргументы сверять по вендорному исходнику (`file:line`), а не по памяти.
4. Text patch — только с `allow_smp=0` guard'ом; на 8-CPU девайсе запрещён по умолчанию.
5. Гейты: `node tools/audit_hook_safety.mjs` (статика) + `tests/qemu_smp_stress_gate.sh`
   (4 vCPU стресс) на каждый модуль; на устройстве — `tests/device_deep_test.sh <mode>`
   по одному модулю за запуск с breadcrumb.
6. Паника ловится только на чистых panic-путях (OEM last_kmsg/minidump); hard hang не оставляет
   трейса (нет lockup-детекторов, pstore dmesg-зоны). Для hard hang единственный след —
   breadcrumb + хвосты потоков watcher'а.

## Дополнение 2026-12-22 — follow-up v2.1.1

Находки D1–D20 остаются как написаны. Цикл 2.1.1 перепроверил
проревьюированную поверхность и исправил то, что нашёл повторный аудит:

- **Off-by-one в декодировании shadow (ktramp):** метка вытеснения в shadow
  5.10 декодируется сдвигом 18 (`xa_to_value >> 1`, workingset-бит, memcg id
  16), а не 19. Неверный сдвиг завышал refault-дистанции ~2x (ветка 2 вместо
  ветки 1); исправлено в `ktramp_policy.h` с unit-тестом.
- **Измеренный ноль ≠ отсутствие данных (ktramp):** refault-дистанция 0
  (метка вытеснения == `nonresident_age`) — настоящий refault; `kt_policy_nr`
  теперь принимает явный флаг `has_d` (`lvhas` на lruvec) вместо трактовки
  `d==0` как «нет данных».
- **Новый модуль `tcp_md5` (F-014)** проаудирован по тем же правилам:
  stop_machine prologue-трамплины с restore при выгрузке, proc-write
  возвращает count, без аллокаций в atomic-контексте, `/proc/tcp_md5` режим
  0600, инертен до `enable`. Hook-safety lint: `files=22 violations=0 warnings=0`.
- **memcg_track:** все 4 хука charge/uncharge теперь резолвятся (две честные
  unresolved-записи из ревью закрыты).
- Полный вердикт по модулям для 2.1.1: [`COMPLETENESS-AUDIT-20261222.md`](COMPLETENESS-AUDIT-20261222.md).
