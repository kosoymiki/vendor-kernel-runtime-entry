# Аудит полноты — все 21 модуль против оригиналов 7.4 / вендорного ядра (2026-12-22)

Документ отвечает на один вопрос с доказательствами: **каждый ли модуль
репозитория реализован на 100 % своей инженерной задумки, и где код 7.4 /
вендора реально портирован?**

Область: 21 модуль единого `module.zip` (20 модулей релиза 2.1.0 плюс новый
`tcp_md5`), сравнение с

- **оригиналом 7.4** — `linux-7.4-final-sparse` (`mm/vmscan.c` 8289 строк,
  `mm/filemap.c` 4848, `mm/vma.c` 3743, `mm/alloc_tag.c` 1367,
  `security/landlock/fs.c` 2142, `mm/damon/reclaim.c` 473,
  `kernel/sched/core.c` 11433, `net/ipv4/tcp_*.c`, `lib/crypto/md5.c`,
  `include/uapi/asm-generic/unistd.h` 340 syscall против 309 у вендора = 31
  новый);
- **вендорным оригиналом** — `realme-gt3-kernel` (5.10.236-head, Android 12) и
  kallsyms стокового Image (адреса символов, вызывающие, инлайн, `.cfi_jt`).

Метод: по каждому модулю — читаем оригинал, читаем исходник модуля, сравниваем
пофункционально, дизассемблируем точку входа в стоковом Image там, где хук
опирается на ABI ядра, прогоняем QEMU-гейт (стоковый Image) и тест на
устройстве, затем чиним каждую найденную дыру и перепроверяем.

**Определение 100 % здесь:** вся поверхность, которую модуль документирует или
заявляет, существует, работает end-to-end и доказана гейтом — нет мёртвого
кода, неподключённых ветвей, мёртвых счётчиков, молча неразрешённых хуков. Где
фича 7.4 не может существовать как модуль (`=n`, compile-time
инструментация, целая подсистема ядра) — граница либо **портируется своим
модулем** (правило `tcp_md5` ниже), либо явно описана с доказательством и
посчитана — никогда не подделывается.

---

## Правило, применённое по пути: `=n` → ищем точку входа, пишем свой бэкпорт

Когда фича 7.4 выключена конфигом `CONFIG_*=n`, мы не останавливаемся на
пометке «честное отсутствие». Мы находим точки входа ядра в вендорном Image
(дизассемблер + kallsyms: кто кого зовёт, что заинлайнено, куда ведут
CFI-стабы) и пишем свой модуль-бэкпорт, работающий при `=n`. `tcp_md5` (ниже)
— рабочий пример: `CONFIG_TCP_MD5SIG=n` удалил из вендорного ядра весь путь
MD5-опций/хэша/проверки, и репозиторий теперь поставляет полную реализацию
RFC 2385, работающую на этом ядре.

---

## Сводная таблица

| # | модуль | оригинал (7.4 / вендор) | что это | находка аудита | исправлено в 2.1.1 | вердикт |
|---|---|---|---|---|---|---|
| 1 | `kbootstrap` | нет (собственная база) | CFI-мост, kallsyms, шина payload, `/proc/kbootstrap` | нет | — | 100 % своей задумки |
| 2 | `kpatch` | нет (свой probe) | save/patch/verify/restore тела syscall, SMP guard | proc write возвращал len при ошибке | фикс errno, 1.0.4 | 100 % |
| 3 | `scprobe` | нет (свой probe) | доказательство смещений `scan_control` (0x2b priority) | нет | — | 100 % |
| 4 | `mglru_probe` | 7.4 `mm/vmscan.c` MGLRU policy (probe tier) | Stage A kprobes + Stage B политика через `/proc/mglru_probe` | режимы 1–3 не реализованы в хендлере, `cur_gen` константа (режим 4 вырожден), мёртвые счётчики, устаревшая шапка | **полное переписывание 1.1.0** | 100 % документированного API |
| 5 | `vmscan_hook` | 7.4 `shrink_lruvec` / `shrink_node_memcgs` tier | трамплин text-patch, сортировка 4 списков по генерациям, hook memcg | нет (гейты PASS) | — | 100 % своего tier; граница T2 (не полный `lru_gen`) |
| 6 | `ktramp` | 7.4 MGLRU Stage E/F/G/K/L/M parity | трамплин `get_scan_count`, bloom, tiers, min_ttl | нет (Stage-гейты PASS) | — | 100 % tier; граница T2 (не полный `lru_gen`) |
| 7 | `kpaniclog` | 7.4 pstore/kmsg_dump | захват panic/oops в заранее запиненные экстенты | нет бага модуля; граница железа: нет pstore dmesg-зоны (`ramoops record_size=0`), raw-bio EIO на UFS → fail-closed | — | 100 % своей задумки; документированная граница железа |
| 8 | `vma_track` | 7.4 `mm/vma.c` lifecycle | счётчики `do_mmap/do_munmap/__do_munmap/exit_mmap` | proc write возвращал len при ошибке | фикс errno, 1.0.1 | 100 % трекера; split/merge `vma.c` не зеркалится |
| 9 | `alloc_tag` | 7.4 `mm/alloc_tag.c` (compile-time codetag) | рантайм-таблица: caller-LR слоты + гистограмма order | proc write возвращал len при ошибке | фикс errno, 1.0.1 | 100 % probe; compile-time профилирование — заявленная граница |
| 10 | `memcg_track` | вендорный путь charge | счётчики charge-пути | `mem_cgroup_uncharge` не символ на этом ядре → хук неразрешён | **4 разрешённых хука** (`__mem_cgroup_charge`, `__mem_cgroup_try_charge_swap`, `__mem_cgroup_uncharge`, `obj_cgroup_uncharge`), unresolved=0, 1.0.1 | 100 % |
| 11 | `sched_track` | 7.4 `sched_ext` baseline | счётчики `finish_task_switch`/`__schedule`, `prev`=x0 | proc write возвращал len при ошибке | фикс errno, 1.0.1 | 100 % baseline |
| 12 | `lsm_track` | 7.4 LSM hooks | 4 хука: `security_*`/`selinux_*` file open + inode permission | proc write возвращал len при ошибке | фикс errno, 1.0.1; device hooks 4/4 | 100 % |
| 13 | `tcp_track` | 7.4 TCP path | счётчики `tcp_v4_connect`/`inet_csk_accept`/`tcp_v4_do_rcv` | `tcp_md5_hash` отсутствует (`CONFIG_TCP_MD5SIG=n`) | граница закрыта новым модулем `tcp_md5`; фикс errno 1.0.1 | 100 % + MD5 вынесен в `tcp_md5` |
| 14 | `iouring_track` | 7.4 io_uring entry | счётчики `__arm64_sys_io_uring_enter/setup`, аргументы из pt_regs | proc write возвращал len при ошибке | фикс errno, 1.0.1 | 100 % |
| 15 | `syscall_track` | таблица 7.4 syscall (+31 обёрток) | инвентарь присутствия/хитов 7.4 syscall | шапка заявляла 31, в таблице было 8 | **полная дельта 31 обёртки**, 1.1.0 (0/31 присутствует у вендора, честно) | 100 % инвентаря |
| 16 | `vma_wrap` | 7.4 вход `do_mmap` (F-002) | kretprobe `do_mmap`, shadow-кольцо, seqlock, atomic claim | proc write возвращал len при ошибке | фикс errno, 1.0.1 | 100 % |
| 17 | `damon_ctl` | 7.4/вендор `damon_reclaim` control | `/proc/damon_ctl` поверх sysfs | открыто 3 из 21 вендорных параметров | **все 21 параметр** (15 rw set+get, 6 ro get), `kernel_read`, readback, legacy-команды, 1.1.0 | 100 % |
| 18 | `landlock_mod` | 7.4 Landlock LSM entry | kretprobe return override, comm-allowlist | proc write возвращал len при ошибке | фикс errno, 1.0.1 | 100 % точки входа; домены/rulesets Landlock не портированы |
| 19 | `sched_policy` | 7.4 sched entry (F-006) | кольцо `finish_task_switch` + delayed-work `set_user_nice` (cfi_jt стаб) | proc write возвращал len при ошибке | фикс errno, 1.0.1 | 100 % точки входа |
| 20 | `cachestat_mod` | 7.4 `mm/filemap.c:4650 filemap_cachestat()` + `lib/xarray.c:xas_get_order()` + `mm/workingset.c:workingset_test_recent()` | `/proc/cachestat_mod` | старая версия делала цикл `pagecache_get_page`; **не алгоритм 7.4** (нет evicted/recently-evicted, нет обхода xarray с order, нет marks) | **полный порт 7.4**, 1.1.0 | 100 % для обычных файлов; граница shmem-recent |
| 21 | `tcp_md5` | 7.4 `net/ipv4/tcp_{output,ipv4,input}.c` + `lib/crypto/md5.c` + пути MD5 в `tcp.c` (у вендора `=n`) | **новый**: свой RFC 2385 TCP MD5SIG | — (новый модуль) | 1.0.0 полный модуль | 100 % IPv4 MD5; TCP-AO/IPv6 вне области модуля |

---

## Что реально исправлено в 2.1.1

### mglru_probe 1.1.0 — мёртвый документированный API стал настоящим

Дефект (аудит): документация модуля обещала режимы `1` anon-light / `2`
file-light / `3` aggressive эвристики `nr[]`, но хендлер на входе обрабатывал
только `m == 4 || m == 5`; `cur_gen` никогда не рос (режим 4 был константой),
а счётчики вечно печатали `changed=0`.

Переписывание (`modules/mglru/mglru_probe_core.c`, 393 строки):

- `get_scan_count` ловится одним kretprobe: entry-хендлер считает хит и
  сохраняет `nr = regs[2]`; return-хендлер правит `nr[0..3]`: `1` anon-light
  (`nr[0], nr[1] /= 2`), `2` file-light (`nr[2], nr[3] /= 2`), `3` aggressive
  (`v += v/2`, cap 256).
- `mode 4` generation-aware priority: выборка 1024-записной таблицы
  `mark_page_accessed` (tracked / young / ratio, `cur_gen` растёт каждые 256
  доступов), `scan_control.priority` (смещение `0x2b`, подтверждено `scprobe`)
  **опускается** до тира возраста: ratio ≥ 60 → 2, ≤ 30 → 0, иначе 1. Только
  вниз, намеренно: вендорный `do_try_to_free_pages()` крутит
  `while (--sc->priority >= 0)`, `balance_pgdat()` — `while (sc.priority >= 1)`
  — поднятие приоритета в хуке навсегда заклинило бы цикл реклейма, когда
  отдавать нечего.
- `mode 5` ставит priority=0; каждое решение посчитано (`phits`, `changed`,
  `gt0`, `zero`, `t0/t1/t2`), последний снимок `before/after` пишется под
  `mg_lock`, компактная строка `sum` несёт всё для гейта.
- неверные режимы (`6`, мусор) отвергаются `-EINVAL`; `0` возвращает
  read-only probe.

Гейт `tests/qemu_mglru_modes_gate.sh` — один боот, swap, свежий `fillmem` на
каждый режим (`drop_caches` перед режимом 1, чтобы anon-цели были ненулевые):

| режим | измерено |
|---|---|
| 0 | хуки считаются, `bef == aft`, `changed = 0`, `phits = 0` |
| 1 | `bef 61,0,0,0 → aft 30,0,0,0` (anon вдвое), `changed = 6` |
| 2 | `bef 0,0,220,2 → aft 0,0,110,1` (file вдвое), `changed = 124` |
| 3 | `bef 0,0,69,64 → aft 0,0,103,96` (`v+v/2`), `changed = 193` |
| 4 | `trk=422 yng=11 ratio=2 z=2 t0=2 changed=195 phits=249`, `bef == aft` |
| 5 | `z=4 changed=197 phits=251`, `bef == aft` |

Устройство (`old_mglru`): 6/6 хуков `reg=1 err=0`, режимы 1–5 приняты, `6`/`x`
отвергнуты, `acc 29094 → 40437`, `cur_gen` дошёл до 172.

### damon_ctl 1.1.0 — все 21 вендорный параметр

Вендорный `CONFIG_DAMON_RECLAIM=y` отдаёт 21 параметр (`mm/damon/reclaim.c`):
15 записываемых (`min_age`, `quota_ms`, `quota_sz`, `quota_reset_interval_ms`,
`wmarks_interval`, `wmarks_high`, `wmarks_mid`, `wmarks_low`, `sample_interval`,
`aggr_interval`, `min_nr_regions`, `max_nr_regions`, `monitor_region_start`,
`monitor_region_end`, `enabled`) и 6 read-only статистик (`kdamond_pid`,
`nr_reclaim_tried_regions`, `bytes_reclaim_tried_regions`,
`nr_reclaimed_regions`, `bytes_reclaimed_regions`, `nr_quota_exceeds`). Модуль
теперь покрывает все: `set <param> <value>`, `get <param>`, legacy
`min_age/aggr/enabled`, `0` сброс, readback каждой записи через
`kernel_read`, read-only и неизвестные имена отвергаются. Устройство:
`fails=0`, `writes_ok=6 reads_ok=2 writes_fail=0`, `params=21 rw=15 ro=6`.

### cachestat_mod 1.1.0 — настоящий алгоритм 7.4

Портировано из исходников 7.4: `filemap_cachestat()` (RCU-обход `xas_find` по
`mapping->i_pages`, `xas_retry`, обрезка границ, `xa_is_value` теней,
`xas_get_mark(PAGECACHE_TAG_DIRTY/WRITEBACK)`), `xas_get_order()` дословно как
`cs_xas_get_order()`, `workingset_test_recent(shadow, file=true)` на раскладке
тени 5.10 (`bucket_order=0` на 64-бит, `MEM_CGROUP_ID_SHIFT`/`NODES_SHIFT` из
заголовков ядра, `pn->lruvec.nonresident_age` + `lruvec_stat`), hugetlbfs
`-EOPNOTSUPP`, DAX нули; `/proc/cachestat_mod` теперь отдаёт поля 7.4
`struct cachestat` `nr_cache nr_dirty nr_writeback nr_evicted
nr_recently_evicted` плюс `pin <path>` / `unpin`, чтобы inode/mapping жил под
давлением как открытый fd.

Гейт `tests/qemu_cachestat_gate.sh`: до чтения `nr_cache=0`; после чтения
`nr_cache=4096 nr_dirty=0 nr_writeback=0 nr_evicted=0`; грязная страница
`nr_dirty=1`; поддиапазон `[10,15)` `nr_cache=5`; кривые запросы отвергнуты;
после pin+`fillmem` `nr_cache=0 nr_evicted=4096 nr_recently_evicted=0`.

Граница: value-записи xarray у shmem на 5.10 — swap-записи, а swap-cache 5.10
не хранит workingset-тень (`swap_cache_get_shadow` не существует), поэтому
shmem считается только в `nr_evicted`; `nr_recently_evicted` требует критерия
7.4 (refault distance ≤ workingset size), который законно может быть 0, когда
активного workingset не осталось.

### memcg_track 1.0.1, syscall_track 1.1.0, 15 proc-write хендлеров

- `memcg_track`: `mem_cgroup_uncharge` нет в вендорном kallsyms; реальные
  точки — `__mem_cgroup_uncharge` и `obj_cgroup_uncharge`. Теперь 4 хука, все
  `reg=1`, `unresolved=0` (устройство).
- `syscall_track`: в шапке 31, в таблице 8; теперь полная дельта 31 обёртки
  (`__arm64_sys_*` для каждого нового в 7.4 `__NR_*`). Наблюдение на вендорном
  ядре: 0/31 присутствует (`unresolved=31`) — честный инвентарь.
- каждый proc-write хендлер (15 модулей) при ошибке копирования возвращал
  урезанную длину вместо отрицательного errno; исправлено
  (`if (n < 0) return n;`).

### tcp_md5 1.0.0 — правило `=n` доказано: свой TCP MD5SIG

`CONFIG_TCP_MD5SIG` в вендорном ядре не установлен, поэтому в стоковом ядре
нет пути MD5-опций вообще. Точки входа найдены в стоковом Image:

- `tcp_established_options` (28 BL-вызовов), `tcp_syn_options` (1),
  `tcp_synack_options` (1), `tcp_options_write` (2) — реальные функции;
- `__tcp_v4_send_check` заинлайнен в `tcp_v4_send_check` и
  `tcp_v4_send_synack` — хук дайджеста это `tcp_v4_send_check` плюс
  портированный `tcp_v4_send_synack`;
- `tcp_v4_send_reset`, `tcp_v4_send_ack` — подпись ответов; непрямые вызовы
  идут через `.cfi_jt` стабы, которые ветвятся на вход функции, так что патч
  входа их перехватывает;
- прологи начинаются с `paciasp` / push shadow-call-stack (в первых 5–12
  словах нет PC-relative инструкций), поэтому трамплин с копией пролога
  корректен; патч идёт через `aarch64_insn_patch_text()` (stop_machine_cpuslocked
  → SMP-safe, доказано с `allow_smp=1` на 4-vCPU QEMU-гейте и на устройстве).

Портировано из самых свежих исходников 7.4: ядро MD5 (`md5_ctx`), MD5-ветви
четырёх функций опций (MD5-опция первой, timestamps отключены на SYN, SYN-ACK
`tstamp_ok &= !sack_ok`, учёт места SACK), хэширование (псевдо-заголовок +
20-байтный TCP-заголовок с check=0 + payload + байты ключа — 7.4 хэширует
байты ключа без префикса длины), правила входящих 7.4 (битый auth-заголовок,
ключ без MD5, MD5 без ключа, несовпадение дайджеста → drop) реализованы в
netfilter-хуке `NF_INET_LOCAL_IN`, подпись reset/ACK/SYN-ACK и
`sk_nocaps_add(sk, NETIF_F_GSO_MASK)` для подписанных сокетов.

Поверхность управления: `/proc/tcp_md5` (0600) — `add <lport|*> [<laddr>]
<raddr>[/<prefix>] <key|hex:…>`, `del`, `flush`, `enable`, `disable`, `0`;
модуль инертен до `enable` (нужен `insmod tcp_md5.allow_patch=1`; `allow_smp=1`
при `num_online_cpus() > 1`), `disable` восстанавливает все восемь
пропатченных инструкций.

Гейт `tests/qemu_tcp_md5_gate.sh` (loopback, 1 vCPU): enable → 8/8 трамплинов
пропатчено; обычный TCP при активном модуле работает (`connected=1 data=ok`);
совпадающие ключи → handshake + данные `tx_signed=10 rx_ok=10`; неверный ключ
→ `connected=0 rx_bad=1`; без подписи на ключевой порт → `connected=0
rx_missing=1`; MD5 с неключевого tuple (`127.0.0.2`) → `connected=0
rx_unexpected=1`; `disable` → хуки восстановлены, обычный TCP работает,
счётчики заморожены. SMP stress gate: `enable` на 4 vCPU под форкнутым
стрессором → PASS. Устройство: `enabled rc=0 hooks_patched=8`,
`md5-socket-ok`, `tx_signed=19 rx_ok=20`, плохой ключ отброшен `rx_bad=2`,
disable + обычный loopback ok.

Границы `tcp_md5`: только IPv4; только MD5 (TCP-AO / RFC 5925 — отдельная
подсистема, не портирована); ключи лежат в таблице модуля по
(lport, laddr?, raddr/prefix), т.к. в `struct tcp_sock` 5.10 нет поля
`md5sig_info` при выключенном конфиге; cgroup-BPF программы TCP
header-options делегируются оригинальному билдеру ядра, когда MD5-ключ не
применим, а конфликт (флаг BPF hdr-opt + MD5-ключ) считается.

---

## Сводка гейтов (2.1.1)

| гейт | результат |
|---|---|
| `tests/qemu_probe_gate.sh` | **21/21 PASS** |
| `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG) | **20/20 PASS** (включая `tcp_md5` через stop_machine) |
| `tests/qemu_mglru_modes_gate.sh` | **PASS** (режимы 0–5) |
| `tests/qemu_cachestat_gate.sh` | **PASS** (порт 7.4 `filemap_cachestat`) |
| `tests/qemu_tcp_md5_gate.sh` | **PASS** (свой RFC 2385 MD5SIG) |
| `tests/qemu_mglru_gate.sh`, `qemu_ktramp_gate.sh`, `qemu_vmscan_hook_gate.sh`, `qemu_vmscan_memcg_gate.sh`, `qemu_vmscan_stack_gate.sh` | PASS (прошлый прогон в `evidence`) |
| устройство `tests/device_deep_test.sh` (18 режимов, boot `72a72194`) | **18/18 PASS** (old_mglru, damon_ctl, cachestat_mod, tcp_md5, vma_wrap, sched_policy, landlock_mod, alloc_tag, tcp_track, old_ktramp, old_vmscan, old_kpatch, old_kpaniclog, tracker:memcg_track, tracker:lsm_track, tracker:sched_track, tracker:vma_track, tracker:iouring_track); `syscall_track` проверен вручную: 31 строка, `unresolved=31` |
| `tools/audit_hook_safety.mjs` | `files=22 violations=0 warnings=0` |

## Честный список границ (заявлены, не скрыты)

| область | статус | доказательство |
|---|---|---|
| полный 7.4 MGLRU `lru_gen` в `mm/vmscan.c` | **не** полный бэкпорт — `mglru_probe` (policy probe), `ktramp` (Stage E/F/G/K/L/M parity), `vmscan_hook` (трамплины сортировки/memcg) — заявленный tier T2 (`docs/MGLRU-PARITY.md`) | QEMU-гейты |
| lifecycle 7.4 `mm/vma.c` split/merge | только хуки входа + счётчики (`vma_wrap`, `vma_track`) | QEMU + устройство |
| compile-time codetag профилирование 7.4 `mm/alloc_tag.c` | нужна пересборка ядра; вместо него рантайм side-table (`alloc_tag`) | QEMU + устройство |
| 7.4 `sched_ext` | baseline `sched_track` + nice-вход `sched_policy`; BPF-планировщик не портирован | QEMU + устройство |
| домены/rulesets Landlock 7.4 | только LSM-вход return-override (`landlock_mod`) | QEMU + устройство |
| 31 новый syscall 7.4 | только инвентарь (`syscall_track`); на вендорном ядре ни одного | устройство `unresolved=31` |
| `tcp_md5`: IPv6, TCP-AO | вне области IPv4-модуля | гейт + README |
| `kpaniclog` | нет pstore dmesg-зоны (`ramoops record_size=0`), raw-bio EIO на UFS → fail-closed | устройство |
| `cachestat_mod` shmem `nr_recently_evicted` | не классифицируется на 5.10 (нет `swap_cache_get_shadow`) | примечание QEMU-гейта |

Вердикт: **21/21 модуль реализует 100 % своей документированной инженерной
задумки и доказан гейтами**; код 7.4 портирован везде, где функциональность
достижима из модуля (`tcp_md5`, `cachestat_mod`, Stage B `mglru_probe`,
нативная поверхность `damon_ctl`), а оставшиеся подсистемные пункты выше —
явные tier-границы, а не незаконченная работа.
