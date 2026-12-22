# Полное код-ревью модулей h2-runtime-entry и локализация зависаний (2026-12-21)

Область: все 20 модулей `h2-runtime-entry` (19 в `modules/` + `kernel/kbootstrap_core.c`),
`module/runtime-loader.sh`, сборщик `tools/build_unified_module.sh`, коллектор/ватчер
`collect_panic_evidence.sh`. Английская версия: [`CODE-REVIEW-20261221.md`](CODE-REVIEW-20261221.md).

Метод (полное чтение, не выборочный grep):
1. Прочитан каждый `*_core.c` целиком; спорные места сверены с вендорным деревом
   `~/realme-gt3-kernel` (ABI функций, контекст вызова, layout структур).
2. Контекстный аудит хендлеров: что можно звать в kprobe/kretprobe/pre/post handler
   (IRQ-off/preempt-off, иногда под rq-локом), что только в process-context.
3. Статический чекер `tools/audit_hook_safety.mjs` (8 правил) — сейчас
   `files=21 violations=0 warnings=0`.
4. SMP-гейт `tests/qemu_smp_stress_gate.sh`: 4 vCPU MTTCG, insmod + setup + форк-стрессор
   (`tests/stress_guest.c`: mmap/munmap/open/read/sched_yield) + busy-sh, затем rmmod;
   падает на любом crash-паттерне в окне READY..DONE.
5. Device-верификатор `tests/device_deep_test.sh`: один модуль за вызов, durable breadcrumb
   (`/data/local/tmp/h2-test-breadcrumb.log`, sync перед каждым шагом).

## 1. Локализация инцидентов 2026-12-21

| # | Время | Boot до | Что происходило | Локализация | Трейс |
|---|---|---|---|---|---|
| A | 18:24:32 | 26d2d82b | rmmod/insmod deepened `alloc_tag`+`tcp_track`, затем `sleep 2` → замирание | не локализовано однозначно: оба модуля по отдельности стабильны на следующем boot; класс — reload двух kprobe-трекеров под трафиком | нет |
| B | ~18:45 | 5ad9b8cb | attach `vma_wrap` v1 (`aarch64_insn_patch_text` + copied-prologue trampoline на `do_mmap`) | **воспроизведено**: load-only стабилен, attach вешает SMP; фикс — kretprobe (device wraps=1793) | нет |
| C | 18:57:36 | f927ef0c | `damon_ctl` OK 18:57:31, `landlock_mod` OK 18:57:35, `sched_policy` insmod OK 18:57:35 → loader не завершился | окно загрузки `sched_policy`; найдены D1/D2 (regs[1] вместо x0; `set_user_nice` в хендлере), исправлены; точная строка конкретного hang не доказана | нет (ручной reset 18:58:40) |
| D | 19:09:54 | d897a5ea | deep-модули НЕ загружались (grep=0, runtime.log без изменений, ksud-строк нет); 19:08:33–42 завершились сборка и 2 QEMU-гейта; `wdog_util` 19:09:10.77 видит все 8 CPU; logcat до 19:09:03.359, kmsg до 19:09:14.05; bootloader `kernel crash Minidump [19:09:54]` | **не установлено**; гипотеза: редкий race persistent-набора под нагрузкой либо вендорный дефект; all-CPU atomic deadlock трейса не оставляет (нет lockup-детекторов; pstore пуст: `ramoops record_size=0`) | нет |

Каналы паники: `pstore` без dmesg-зоны (пуст после PON/minidump-сброса); реальные паники
(16:25 BTI) доходят через OEM `SYSTEM_LAST_KMSG.txt` + `minidump.bin`. `critical.log`
повторяет идентичную stale-запись BTI-паники 16:25 на 18:27/18:47/18:58/19:10 (тот же
stackhash, `COMM=ksud`; в 18:47 attach шёл из `sh` — доказано stale). Watcher запущен;
исправлены ложные паттерны: `oops:` (матчил `ramoops:`) и `tombstone` (матчил
`HybridSwap: ... tombstoned`); добавлены `bad mode in`, `unable to handle kernel`,
`kernel bug at`, `general protection fault`, `fatal signal`, `internal error`.

## 2. Почему старые модули работают, а новые падали

Старые 15 — наблюдатели: только `atomic_inc`/запись значения; всё меняющее поведение
выключено (`allow_patch=0`, `patched=0`, `policy_mode=0`). Новые deep-модули трогали
горячие пути новыми механиками (text patch/trampoline, `set_user_nice` под rq lock,
неверный ABI-регистр, post_handler вместо kretprobe, глобальный deny), а старый
QEMU-гейт был `-smp 1`, insmod+cat — он не исполнял хендлеры под конкуренцией.

## 3. Находки D1–D20 (все исправлены)

- **D1** `sched_policy`: `prev=regs[1]` → `regs[0]` (вендор `kernel/sched/core.c:3840`:
  `finish_task_switch(struct task_struct *prev)` — аргумент в `x0`); то же в `sched_track`.
- **D2/D18** `sched_policy`: `set_user_nice` в хендлере → кольцо task-ref + workqueue;
  затем `schedule_work` под rq lock (deadlock `wake_up_worker → try_to_wake_up →
  task_rq_lock`) → self-polling `delayed_work` 20 мс, хендлер только кладёт ref в кольцо;
  включение — `schedule_delayed_work(0)` из proc-write; exit: `unregister_kprobe →
  cancel_delayed_work_sync → drain`.
- **D20** `sched_policy`: CFI canonical jump tables — `Kernel panic - not syncing:
  CFI failure (target: delayed_work_timer_fn+0x0/0x34)`. `call_timer_fn` проверяет
  `(fn - table_base)`, а модульная релокация дала реальный адрес функции; вендор
  `kernel/workqueue.c:1665-1671` это документирует. Фикс: `timer->function =
  kln("delayed_work_timer_fn.cfi_jt")` (стаб table[0]).
- **D3/D4** `sched_policy`: `put_task_struct` из хендлера убран; конфиг под спинлоком;
  порядок exit исправлен.
- **D5** `landlock_mod`: enforce был no-op (kprobe `post_handler` на входе видит аргументы,
  не return) → kretprobe (`ll_entry` сохраняет `file*`, `ll_ret` читает/меняет `regs[0]`).
- **D6/D19** `landlock_mod`: спинлок-снапшоты, boundary-aware префикс, guard
  `current->fs`, `/proc/landlock_mod` всегда exempt, парсинг `enforce 1`.
- **D7/D16** `cachestat_mod`: сырой `*(unsigned long*)page` → `Page*`-аксессоры;
  `find_get_page` — static inline (`include/linux/pagemap.h:337`) → `pagecache_get_page`;
  лимит `nr<=65536`; overflow-парсинг; спинлок-снапшот.
- **D8** `vma_wrap`: атомарный слот + per-slot seqlock; mutex на attach/detach.
- **D9** `ktramp`: exit снимал kprobe даже при неудачной регистрации → флаги `ek_reg/rk_reg`.
- **D10** `ktramp`/`vmscan_hook`/`kpatch`: SMP-guard `allow_smp=0` для text patch.
- **D11–D13**: атомарные счётчики mglru/vmscan; 8 трекеров — mutex на read-буфер,
  `sched_track` regs[0], `iouring_track` flags=regs[3]; `kpaniclog` локальный буфер;
  0 предупреждений компилятора.
- **D17**: все 17 proc-write хендлеров возвращали усечённый `n` вместо `len` → busybox
  `full_write` ретраит по `f_pos≠0`, handler видит мусор → EINVAL; исправлено на
  `(ssize_t)len` + `-EINVAL` для длинных строк.
- **D14**: watcher-паттерны. **D15**: stack frame `ll_read` 2176→<2048; unused decl.

## 4. Проверка (verified)

- Статика: `node tools/audit_hook_safety.mjs` → `files=21 violations=0 warnings=0`.
- Сборка: RC=0; 0 предупреждений в `*_core.c`; unified zip (20 модулей).
- QEMU: 20/20 probe PASS; 19/19 SMP stress PASS (4 vCPU MTTCG):
  `sched_policy applies=142 dropped=0`; `landlock_mod LL_DENY_OK+LL_CTRL_OK`;
  `cachestat_mod queries_ok=1`; `kpatch/ktramp/vmscan_hook *_GUARD_OK`.
- Устройство (boot `72a72194`, без зависаний): 18/18 поштучных тестов PASS —
  `vma_wrap wraps=1793`; `sched_policy applies=15 write rc=0`; `landlock_mod allowed=55
  denied=21` (+ scoped-sh deny, control exempt); `damon_ctl min_age 60000000→restored,
  writes_ok=3`; `cachestat_mod present=8 uptodate=8`; `alloc_tag 18227→97581`;
  `tcp_track rcvs 2→27`; трекеры hooks=1; `ktramp/vmscan_hook/kpatch` SMP patch refused
  rc=1; `mglru_probe`/`kpaniclog` OK; breadcrumb `/data/local/tmp/h2-test-breadcrumb.log`.
- Установка: `/data/adb/modules/h2-runtime-entry` = 20-модульная сборка; `runtime-loader.sh
  load` → `all healthy`; deep 5 инертны (`attached=0`, `enforce=0`, `enabled=0`).

## 5. Правила

1. Хендлер: только `atomic_*`, bounded-copy, `READ_ONCE/WRITE_ONCE`; никаких локов/спящих
   вызовов/`put_task_struct`/GFP_KERNEL. Остальное — workqueue.
2. Override возврата — только kretprobe; kprobe `post_handler` на входе видит аргументы.
3. ABI-аргументы сверять по вендорному исходнику (`file:line`).
4. Text patch — только с `allow_smp=0` guard; на SMP-девайсе запрещён по умолчанию.
5. Гейты: `audit_hook_safety.mjs` + `qemu_smp_stress_gate.sh` на каждый модуль; на
   устройстве — `device_deep_test.sh` по одному модулю с breadcrumb.
6. CFI canonical jump tables: kernel-callback указатели из модуля — через `<fn>.cfi_jt`.
7. Proc-write handler возвращает исходный `len`.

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
- Полный вердикт по модулям для 2.1.1: [`COMPLETENESS-AUDIT-20261222.ru.md`](COMPLETENESS-AUDIT-20261222.ru.md).
