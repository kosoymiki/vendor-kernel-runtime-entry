# Отчёт о parity MGLRU — runtime-backport против 7.4

Область: что из 7.4 MGLRU воспроизведено runtime-модулями (`ktramp`,
`mglru_probe`, `kpatch`, `kbootstrap`) на vendor-ядре 5.10.236, что
приблизительно и что нельзя воспроизвести без пересборки vmscan.

Метод: каждая строка сравнивает механизм 7.4 (исходники: `mm/vmscan.c`,
`mm/workingset.c`, `Documentation/admin-guide/mm/multigen_lru.rst`) с кодом в
`modules/ktramp/` и выводом QEMU-гейта. Статусы основаны на evidence, а не на
заявлениях.

Легенда: **exact** — тот же алгоритм/данные; **approximate** — то же решение
на runtime-замене; **partial** — только часть механизма; **absent as
structure** — структура не заменяется (side table вместо неё).

| механизм | 7.4 | runtime-реализация | статус |
|---|---|---|---|
| per-memcg состояние поколений | `lru_gen_folio` с `min_seq/max_seq` | `mgseq/mgwin` на memcg из `android_vh_shrink_node_memcgs` | approximate |
| часы поколений | двигаются при создании поколения | **Stage N (режим 4):** 7.4 `should_run_aging()` гейтит `inc_max_seq()`; `inc_min_seq()`/`try_to_inc_min_seq()` двигают самое старое пустое поколение с anon/file coupling-окном; `timestamps[]` штампуются на поколение. Старые режимы E/F/K оставляют скан-эпоху (`window=min(seq,2)`) | **точное решение**, состояние из runtime |
| хранение поколения страницы | folio flags / списки поколений | side table `page -> seq` (8192 записей, hash) | approximate |
| young/cold | принадлежность спискам поколений | `seq` страницы равен текущей эпохе → young, иначе cold | approximate |
| гистограмма возраста вытеснений | generation stats | 4-bucket `ev_age` (0,1,2,3+) на memcg | approximate |
| refault distance | shadow timestamp против `nonresident_age` | идентично: `shadow >> 18` (xa_to_value `>> 1`, workingset-бит, memcg id 16 = EVICTION_SHIFT 18; в Stage N исправлен off-by-one `>> 19`), `lruvec+96`, 46-битная маска | **exact** |
| порог refault | сравнение с `max_seq - min_seq` | **Stage N (режим 4):** правило 7.4 `lru_gen_test_recent` — токен вытеснения = `min_seq` на момент вытеснения, recent iff `abs_diff(max_seq, token) < MAX_NR_GENS`; старые режимы оставляют `32 * window` (счётчики страниц) | **точное правило 7.4** в режиме 4 (окно-масштабируемый legacy в режимах 2/3) |
| адаптивный `min_ttl` | `min_ttl_ms` в миллисекундах | ttl 2..4 из отношения refault/eviction | approximate |
| bloom-фильтр горячих страниц | bloom-фильтры `lru_gen` | per-memcg 4x64-бит фильтра, ротация с гистограммой; счётчики hit/miss | approximate (64-бит на поколение, не на tier) |
| ярусное сканирование поколений | скан от самого старого поколения | ветки 10/11 по самому старому резидентному поколению + доля bloom-hit | approximate (счётчики скана, не обход списков) |
| порог `min_ttl` | поколенческий порог `min_ttl_ms` | **Stage N (режим 4):** 7.4 `lruvec_is_reclaimable` — `timestamps[gen(старейшего evictable)] + min_ttl` против `jiffies` (wrap-safe), ветка 12; старые режимы — возраст эпохи по `jiffies`, управление `m<ms>` | **точное правило** в режиме 4 (возраст эпохи в режимах 2/3) |
| резидентная гистограмма поколений | размеры списков `lru_gen` | per-memcg 4-bucket счётчики, стареющие на один bucket за scan-эпоху (bucket 3 насыщается); `min_seq` из самого старого непустого bucket | approximate (разрешение 4 bucket, без per-page generation-тегов) |
| per-generation LRU-списки | списки `lru_gen` | модуль сортирует inactive-списки ядра в 4 возрастных bucket'а, oldest-first, под `lru_lock`; структур `lru_gen` нет | approximate (реальный порядок списков) |
| folio-пути | multi-order folios | нормализация head-страниц в таблицах модуля; QEMU не производит compound-страниц на LRU (r2-доказанный vendor-гейт THP/CHP init) | partial (unit-tested) |
| патч текста / SMP | n/a | `aarch64_insn_patch_text` (stop_machine), restore | **exact** |
| вход скана per-memcg (`shrink_node_memcgs`) | прямой вызов | трамплин модуля на входе; priority boost; перехват per-node/memcg | **exact entry point** |
| кастомный `shrink_lruvec` (вход vmscan) | пересборка исходников | `vmscan_hook`: функция модуля заменяет `shrink_lruvec`, вызывает штатные `shrink_active_list`/`shrink_inactive_list` | **exact entry point**, приблизительный цикл |
| наблюдаемость | tracepoints | kprobes + vendor-tracepoint; счётчики в `/proc` | **exact** |

## Что доказывают гейты

- **Stage A/B:** kprobe на reclaim path регистрируются 6/6 (`reg=1 err=0`) и
  срабатывают под реальным reclaim; mode 5 переписывает
  `scan_control.priority` (`changed=55/84`, `gt0=55`, `zero=84`).
- **Stage E/F:** per-memcg поколения и часы scan-эпох; холодный кэш уходит в
  ветку полного скана; `y80` защищает рабочий набор (~50.6%); `t5` обнуляет
  file-сканы (100%); реальный refault активирует страницу (ветка 1, истинный
  distance <= 32 после исправления shadow-shift в Stage N);
  restore и unload чистые.
- **Stage G:** адаптивный ttl 2..4 из thrash, 4-bucket возраст вытеснений,
  ветки 8/9 (старые вытеснения → полный скан, молодые → защита).
- **Stage N (M5 semantic port):** часы поколений 7.4 под реальным reclaim —
  `sem=1,3,32,0,0` (1 init, 3 `inc_max_seq`, 32 refault классифицированы как
  recent), `seqmax=6 seqmin=3/3` (окно MAX_NR_GENS держится), min_ttl 60000 мс
  откладывает 793 решения скана (ветка 12), restore + unload чистые.

## Явный gap-list

1. **Нет `lru_gen`-списков.** Сами структуры списков не заменяются; runtime
   использует side table плюс кастомный `shrink_lruvec` (`vmscan_hook`),
   который сортирует inactive-списки ядра в возрастные bucket'ы (oldest-first)
   и вызывает штатные сканеры. Порядок MGLRU-подобный; хранилище — по-прежнему
   списки ядра, а не `lru_gen`.
2. **Хранение часов, не семантика (Stage N закрыл семантику).** Режим 4
   двигает `max_seq` только по условиям 7.4 `should_run_aging()` /
   `inc_max_seq()` / `inc_min_seq()` с `timestamps[]` на поколение; состояние
   по-прежнему питается хуками reclaim, поэтому пустота — это карта
   резидентных счётчиков (`nr_pages`), а не списки `lru_gen`.
3. **Порог refault (закрыт в режиме 4).** Режим 4 классифицирует refault
   поколенческим расстоянием 7.4 `lru_gen_test_recent` (`abs_diff(max_seq,
   token) < MAX_NR_GENS`) через таблицу токенов с ключом по shadow-метке
   вытеснения; в 5.10 shadow нет свободных битов, поэтому это side table
   модуля. Режимы 2/3 оставляют legacy-порог `32 * window`.
4. **`min_ttl` (закрыт в режиме 4).** `lruvec_is_reclaimable` сравнивает
   `timestamps[старейшее evictable поколение] + min_ttl` с `jiffies`; в
   режимах 2/3 остаются адаптивное окно 2..4 и порог по возрасту эпохи.
5. **Folio tails.** `isolate_lru_pages` отбрасывает tail-страницы
   (`mm/vmscan.c:1953`), поэтому probe вытеснения/refault всегда получают head;
   нормализация tail→head покрыта unit-тестом, но не QEMU.
6. **Функциональный паритет, не пересборка исходников.** Модули реализуют
   набор механизмов MGLRU вне `mm/` — shadow-теги поколений, резидентную
   гистограмму и часы `min_seq`, bloom горячих страниц, ярусный скан
   поколений, порог `min_ttl` и refault-окно — хукая/заменяя функции
   (`kpatch`, `ktramp`, kprobes) и не меняя образ ядра. Runtime-бэкпорт списков
   `lru_gen` (собственные generation-списки модуля и сканер вытеснений) —
   следующая волна после Stage N.

## Карта evidence

| стадия | документ | гейт |
|---|---|---|
| A/B | `docs/MGLRU.ru.md` | `tests/qemu_mglru_gate.sh` |
| C/D | `docs/MGLRU-STAGE-E.ru.md` | `tests/qemu_ktramp_gate.sh` |
| E | `docs/MGLRU-STAGE-E.ru.md` | `tests/qemu_ktramp_gate.sh` |
| F | `docs/MGLRU-STAGE-F.ru.md` | `tests/qemu_ktramp_gate.sh` |
| G | `docs/MGLRU-STAGE-G.ru.md` | `tests/qemu_ktramp_gate.sh` |
| K (резидентные часы) | `docs/MGLRU.ru.md` | `tests/qemu_ktramp_stagek_gate.sh` |
| вход vmscan | `docs/VMSSCAN-HOOK.ru.md` | `tests/qemu_vmscan_hook_gate.sh` |
| gdb-доказательство входа | `docs/MGLRU.ru.md` | `tests/qemu_ktramp_gdb_gate.sh` |
| N (M5 семантика) | `docs/MGLRU.ru.md` | `tests/qemu_ktramp_stageN_gate.sh` |

Дельта файлов/LOC 5.10 → 7.4 и матрица фич — в
[`BACKPORT-7.4.ru.md`](BACKPORT-7.4.ru.md).
